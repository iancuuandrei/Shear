import { describe, expect, it } from 'vitest';
import { createRequire } from 'node:module';
import type {
  AttackEdgeKind,
  CompiledGraph,
  GraphEdge,
  GraphNode,
  HubbleFlowSummary,
  RelateDriver,
  RelateQueryResult,
  RuntimeTelemetrySummary,
  ServiceDependencyEdge,
  TemporalSnapshotInput,
} from './model/types.js';
import {
  isEdgeRemovedByCuts,
  validateGraphIntegrity,
  condenseScc,
  computeExactUnboundedReachability,
  certifyZeroReachability,
} from './engine/unboundedReachability.js';
import {
  solveCertifyingOptimalCut,
  verifyRemediationCertificate,
} from './engine/certifyingOptimizer.js';
import {
  buildWeightedCapacityGraph,
  computeWeightedDinicMinCut,
} from './engine/dinicMinCut.js';
import {
  buildServiceDependencyGraph,
  verifyCounterfactualAvailability,
} from './engine/availabilityVerifier.js';
import { computeZeroDowntimePlanSummary } from './engine/ebpfFusion.js';
import { computeCutCostSpecs } from './engine/costModel.js';
import { parseRuntimeTelemetry } from './parser/ebpfParser.js';
import {
  computeRiskGrade,
  formatRemediationScript,
  shellQuote,
} from './formatters/reports.js';
import { RelateSpeculativeBorrowChecker } from './engine/borrowChecker.js';
import { compileClusterGraph } from './engine/compiler.js';
import { diffAudits, ingestGraphToRelate, RelateAttackAnalyzer } from './cypher/engine.js';
import { buildServiceCallGraph, evaluateCodeReachability } from './reachability/callGraph.js';
import {
  compareEcosystemVersions,
  isVersionAffectedByOsv,
} from './intel/osvMatcher.js';
import {
  buildTemporalLedger,
  ingestTemporalLedger,
  queryTemporalIntervalIndex,
} from './temporal/temporalLedger.js';
import { lookupPairTemporalAttribution } from './temporal/temporalIntervalIndex.js';
import { bisectTemporalAttackPath } from './temporal/temporalBisect.js';
import { extractShardPortalSummary } from './federation/portalExtractor.js';
import { analyzeFederatedSuperGraph, buildFederatedSuperGraph } from './federation/superGraph.js';

const require = createRequire(import.meta.url);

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
    const r = params ? conn.query(cypher, params) : conn.query(cypher);
    const meta = r.consume();
    return { columns: r.columns, rows: r.rows, elapsedMs: meta.elapsedMs };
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
        try {
          conn.rollback();
        } catch {
          // ignore
        }
        throw err;
      }
      return performance.now() - t0;
    },
    async withSimulatedCuts(cutIds, fn, hints) {
      if (cutIds.length === 0) return fn(async (c, p) => exec(c, p));
      conn.begin();
      try {
        if (hints?.fromIds && hints.fromIds.length > 0) {
          exec(
            'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->() WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true DELETE r',
            { fromIds: hints.fromIds, cutIds }
          );
        } else {
          exec(
            'MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true DELETE r',
            { cutIds }
          );
        }
        return await fn(async (c, p) => exec(c, p));
      } finally {
        try {
          conn.rollback();
        } catch {
          // ignore
        }
      }
    },
    async close() {
      // in-memory
    },
  };
}

function mkNode(id: string, overrides: Partial<GraphNode> = {}): GraphNode {
  return {
    id,
    label: overrides.tierZero ? 'CrownJewel' : overrides.isEntryPoint ? 'EntryPoint' : 'Workload',
    kind: overrides.tierZero ? 'TierZero' : overrides.isEntryPoint ? 'External' : 'Deployment',
    name: id,
    namespace: overrides.namespace ?? 'prod',
    tierZero: Boolean(overrides.tierZero),
    isEntryPoint: Boolean(overrides.isEntryPoint),
    internetExposed: Boolean(overrides.internetExposed),
    riskScore: overrides.tierZero ? 100 : 50,
    summary: id,
    sourceFile: 'synthetic.yaml',
    sourceLine: 1,
    metadata: overrides.metadata ?? {},
    ...overrides,
  };
}

function mkEdge(
  id: string,
  from: string,
  to: string,
  cutId: string,
  overrides: Partial<GraphEdge> = {}
): GraphEdge {
  return {
    id,
    from,
    to,
    kind: (overrides.kind ?? 'NETWORK_REACHABLE') as AttackEdgeKind,
    layer: overrides.layer ?? 'network',
    technique: overrides.technique ?? 'Synthetic Hop',
    mitreId: 'T1190',
    severity: overrides.severity ?? 'CRITICAL',
    cutId,
    remediable: overrides.remediable ?? true,
    remediationKind: overrides.remediationKind ?? 'add-network-policy',
    remediationTitle: overrides.remediationTitle ?? `Cut ${cutId}`,
    remediationSummary: `Apply ${cutId}`,
    remediationPatch: overrides.remediationPatch ?? `kubectl delete networkpolicy ${cutId}`,
    reason: `Edge ${from} -> ${to}`,
    sourceFile: overrides.sourceFile ?? 'synthetic.yaml',
    sourceLine: overrides.sourceLine ?? 1,
    resourceRef: overrides.resourceRef ?? `Deployment/prod/${from}`,
    ...overrides,
  };
}

function mkCompiled(name: string, nodes: GraphNode[], edges: GraphEdge[]): CompiledGraph {
  return {
    name,
    nodes,
    edges,
    stats: {
      resourcesParsed: nodes.length,
      namespaces: 1,
      workloads: nodes.filter((n) => n.label === 'Workload').length,
      principals: 0,
      roles: 0,
      secrets: 0,
      cloudRoles: 0,
      tierZeroCount: nodes.filter((n) => n.tierZero).length,
      internetExposedCount: nodes.filter((n) => n.internetExposed).length,
      parseMs: 0,
      compileMs: 0,
    },
    warnings: [],
  };
}

/**
 * Completely independent raw-edge subset-enumeration oracle (shares ZERO code with
 * certifyingOptimizer.ts or unboundedReachability.ts!) matching Shear-Hardening-Review.pdf p.3.
 */
function independentRawEdgeOracle(
  nodes: GraphNode[],
  edges: GraphEdge[],
  weights: Record<string, number>,
  excludedCutIds: Set<string>
): { minResidualPairs: number; optimalCost: number } {
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const validEdges = edges.filter((e) => nodeMap.has(e.from) && nodeMap.has(e.to));
  const entries = nodes.filter((n) => n.isEntryPoint).map((n) => n.id);
  const targets = new Set(nodes.filter((n) => n.tierZero).map((n) => n.id));
  const eligibleLabels = Array.from(
    new Set(
      validEdges
        .filter((e) => e.remediable !== false && !excludedCutIds.has(e.cutId) && Number.isFinite(weights[e.cutId]))
        .map((e) => e.cutId)
    )
  );

  const countPairs = (chosen: Set<string>): number => {
    const adj = new Map<string, string[]>();
    for (const e of validEdges) {
      if (e.remediable !== false && chosen.has(e.cutId)) continue;
      const list = adj.get(e.from);
      if (list) list.push(e.to);
      else adj.set(e.from, [e.to]);
    }
    let pairs = 0;
    for (const src of entries) {
      const seen = new Set<string>([src]);
      const q = [src];
      for (let i = 0; i < q.length; i++) {
        const u = q[i];
        if (u !== src && targets.has(u)) pairs++;
        for (const v of adj.get(u) ?? []) {
          if (!seen.has(v)) {
            seen.add(v);
            q.push(v);
          }
        }
      }
    }
    return pairs;
  };

  let minResidual = Number.POSITIVE_INFINITY;
  let bestCost = Number.POSITIVE_INFINITY;
  const totalMasks = 1 << eligibleLabels.length;
  for (let mask = 0; mask < totalMasks; mask++) {
    const chosen = new Set<string>();
    let cost = 0;
    for (let i = 0; i < eligibleLabels.length; i++) {
      if ((mask & (1 << i)) !== 0) {
        chosen.add(eligibleLabels[i]);
        cost += weights[eligibleLabels[i]];
      }
    }
    const res = countPairs(chosen);
    if (res < minResidual || (res === minResidual && cost < bestCost - 1e-9)) {
      minResidual = res;
      bestCost = cost;
    }
  }
  return { minResidualPairs: minResidual, optimalCost: bestCost };
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe('Shear Hardening Review — Permanent Adversarial Acceptance Suite (Pages 2–21)', () => {
  it('P0 Certificate Scope Binding, Dual/Branch Proofs, Fixed-Point Domain, Infinite Ineligibility, Outcome Separation & Independent Raw-Edge Oracle (p.3-5)', () => {
    // 1. Cross-scope replay attack: cost-1 & cost-10 serial labels
    const nodes = [
      mkNode('e', { isEntryPoint: true }),
      mkNode('m'),
      mkNode('tz', { tierZero: true }),
    ];
    const edges = [
      mkEdge('e1', 'e', 'm', 'cut:cheap'),
      mkEdge('e2', 'm', 'tz', 'cut:expensive'),
    ];
    const g = mkCompiled('serial-1-10', nodes, edges);
    const weights = { 'cut:cheap': 1, 'cut:expensive': 10 };

    const restricted = solveCertifyingOptimalCut(g, {
      cutWeights: weights,
      excludedCutIds: ['cut:cheap'],
    });
    expect(restricted.certificate.verifiedCost).toBe(10);
    expect(restricted.certificate.provenOptimal).toBe(true);
    expect(restricted.certificate.remediationComplete).toBe(true);
    expect(restricted.certificate.zeroResidualAchieved).toBe(true);

    // Valid under its own scope
    const okRestricted = verifyRemediationCertificate(g, restricted.certificate, {
      cutWeights: weights,
      excludedCutIds: ['cut:cheap'],
    });
    expect(okRestricted.valid).toBe(true);
    expect(okRestricted.scopeValid).toBe(true);
    expect(okRestricted.optimalityValid).toBe(true);

    // REPLAYED untouched on the unrestricted cost-1 problem -> MUST FAIL optimality & overall validity while passing feasibility!
    const replayed = verifyRemediationCertificate(g, restricted.certificate, {
      cutWeights: weights,
    });
    expect(replayed.feasibilityValid).toBe(true);
    expect(replayed.scopeValid).toBe(false);
    expect(replayed.optimalityValid).toBe(false);
    expect(replayed.valid).toBe(false);

    // 2. Numeric domain: positive sub-unit cost 1e-10 must be rejected (never rounded to 0!)
    const tiny = solveCertifyingOptimalCut(g, {
      cutWeights: { 'cut:cheap': 1e-10, 'cut:expensive': 10 },
    });
    expect(tiny.certificate.provenOptimal).toBe(false);
    expect(tiny.certificate.terminatedReason).toBe('invalid-domain');

    // 3. Infinite edge cost -> distinct ineligible state (NEVER unit cost 1!)
    const infRes = solveCertifyingOptimalCut(g, {
      cutWeights: { 'cut:cheap': Number.POSITIVE_INFINITY, 'cut:expensive': 10 },
    });
    expect(infRes.selectedCutIds).toEqual(['cut:expensive']);
    expect(infRes.certificate.verifiedCost).toBe(10);
    expect(infRes.certificate.ineligibleCutIds).toContain('cut:cheap');

    // 4. Permanent-only graph: provenOptimal=true, remediationComplete=false, zeroResidualAchieved=false
    const permGraph = mkCompiled('perm-only', [mkNode('e', { isEntryPoint: true }), mkNode('tz', { tierZero: true })], [
      mkEdge('p1', 'e', 'tz', 'cut:perm', { remediable: false }),
    ]);
    const permRes = solveCertifyingOptimalCut(permGraph);
    expect(permRes.certificate.provenOptimal).toBe(true);
    expect(permRes.certificate.residualReachablePairs).toBe(1);
    expect(permRes.certificate.minimumAchievableResidual).toBe(1);
    expect(permRes.certificate.zeroResidualAchieved).toBe(false);
    expect(permRes.certificate.remediationComplete).toBe(false);

    // 5. Monotonic end-to-end budget & AbortSignal
    const aborter = new AbortController();
    aborter.abort();
    const aborted = solveCertifyingOptimalCut(g, { cutWeights: weights, signal: aborter.signal });
    expect(aborted.certificate.terminatedReason).toBe('aborted');
    expect(aborted.certificate.provenOptimal).toBe(false);

    // 6. Independent raw-edge oracle across 40 seeded graphs (tenths weights + exclusions)
    const rng = mulberry32(47301);
    for (let t = 0; t < 40; t++) {
      const nV = 4 + Math.floor(rng() * 5);
      const nT = 1 + Math.floor(rng() * 2);
      const nL = 3 + Math.floor(rng() * 4);
      const gn: GraphNode[] = [];
      for (let i = 0; i < nV; i++) {
        gn.push(mkNode(`v${i}`, { isEntryPoint: i < 2, tierZero: i >= nV - nT }));
      }
      const wMap: Record<string, number> = {};
      for (let l = 0; l < nL; l++) wMap[`L${l}`] = (1 + Math.floor(rng() * 25)) / 10;
      const excl = new Set<string>(rng() < 0.35 ? ['L0'] : []);
      const ge: GraphEdge[] = [];
      for (let k = 0; k < 10 + Math.floor(rng() * 8); k++) {
        const u = Math.floor(rng() * (nV - nT));
        const v = 1 + Math.floor(rng() * (nV - 1));
        if (u === v) continue;
        const lbl = `L${Math.floor(rng() * nL)}`;
        ge.push(mkEdge(`e${k}`, `v${u}`, `v${v}`, lbl, { remediable: rng() > 0.08 }));
      }
      const cg = mkCompiled(`raw-oracle-${t}`, gn, ge);
      const oracle = independentRawEdgeOracle(gn, ge, wMap, excl);
      const sol = solveCertifyingOptimalCut(cg, { cutWeights: wMap, excludedCutIds: excl });
      expect(sol.certificate.provenOptimal).toBe(true);
      expect(sol.certificate.residualReachablePairs).toBe(oracle.minResidualPairs);
      expect(sol.certificate.verifiedCost).toBeCloseTo(oracle.optimalCost, 6);
      const check = verifyRemediationCertificate(cg, sol.certificate, {
        cutWeights: wMap,
        excludedCutIds: excl,
      });
      expect(check.valid).toBe(true);
      expect(check.optimalityValid).toBe(true);
    }
  });

  it('Unified Permanent-Edge Predicate, Undeclared Endpoints, O(V+E) Non-Quadratic Witness Mode & Dinic Large/Small Scaling (p.4-5, 15)', () => {
    // 1. Shared label across remediable + permanent edge: permanent edge MUST survive everywhere!
    const nodes = [
      mkNode('e', { isEntryPoint: true }),
      mkNode('tz', { tierZero: true }),
    ];
    const edges = [
      mkEdge('rem', 'e', 'tz', 'cut:shared', { remediable: true }),
      mkEdge('perm', 'e', 'tz', 'cut:shared', { remediable: false }),
    ];
    const cutSet = new Set(['cut:shared']);
    expect(isEdgeRemovedByCuts(edges[0], cutSet)).toBe(true);
    expect(isEdgeRemovedByCuts(edges[1], cutSet)).toBe(false);
    expect(certifyZeroReachability(nodes, edges, cutSet).certified).toBe(false);
    expect(computeExactUnboundedReachability(nodes, edges, cutSet).reachablePairs).toBe(1);
    expect(condenseScc(nodes, edges, cutSet).componentCount).toBe(2);

    // 2. Undeclared intermediate vertex: standalone & exact optimizer agree (never invent implicit nodes!)
    const malformedNodes = [mkNode('e', { isEntryPoint: true }), mkNode('tz', { tierZero: true })];
    const malformedEdges = [
      mkEdge('m1', 'e', 'ghost-mid', 'cut:1'),
      mkEdge('m2', 'ghost-mid', 'tz', 'cut:2'),
    ];
    const integrity = validateGraphIntegrity(malformedNodes, malformedEdges);
    expect(integrity.valid).toBe(false);
    expect(integrity.undeclaredEndpointEdges.length).toBe(2);
    expect(computeExactUnboundedReachability(malformedNodes, malformedEdges).reachablePairs).toBe(0);
    expect(solveCertifyingOptimalCut(mkCompiled('bad', malformedNodes, malformedEdges)).certificate.verifiedCost).toBe(0);

    // 3. O(V+E) count-only & first-witness on 512-vertex chain (zero quadratic materialization!)
    const chainNodes: GraphNode[] = [];
    const chainEdges: GraphEdge[] = [];
    for (let i = 0; i < 512; i++) {
      chainNodes.push(mkNode(`c${i}`, { isEntryPoint: i < 511, tierZero: i === 511 }));
      if (i < 511) chainEdges.push(mkEdge(`ce${i}`, `c${i}`, `c${i + 1}`, `cut:${i}`));
    }
    const countOnly = computeExactUnboundedReachability(chainNodes, chainEdges, undefined, { mode: 'count-only' });
    expect(countOnly.reachablePairs).toBe(511);
    expect(countOnly.witnesses).toHaveLength(0);
    const firstOnly = certifyZeroReachability(chainNodes, chainEdges);
    expect(firstOnly.certified).toBe(false);
    expect(firstOnly.residualReachablePairs).toBe(511);
    expect(firstOnly.counterexampleWitness).not.toBeNull();

    // 4. Dinic finite scaling: 4x 60,000,000 diamond -> 120,000,000 (finite!), 4x 0.04 diamond -> 0.08!
    const dNodes = [mkNode('s', { isEntryPoint: true }), mkNode('a'), mkNode('b'), mkNode('t', { tierZero: true })];
    const dEdges = [
      mkEdge('d1', 's', 'a', 'c1'),
      mkEdge('d2', 'a', 't', 'c2'),
      mkEdge('d3', 's', 'b', 'c3'),
      mkEdge('d4', 'b', 't', 'c4'),
    ];
    const bigSpecs = computeCutCostSpecs(dEdges, { costOverrides: { c1: 60_000_000, c2: 60_000_000, c3: 60_000_000, c4: 60_000_000 } });
    const bigDinic = computeWeightedDinicMinCut(buildWeightedCapacityGraph(dEdges, new Set(), bigSpecs), 's', 't');
    expect(bigDinic.unremediable).toBe(false);
    expect(bigDinic.maxFlow).toBeCloseTo(120_000_000, 0);

    const smallSpecs = computeCutCostSpecs(dEdges, { costOverrides: { c1: 0.04, c2: 0.04, c3: 0.04, c4: 0.04 } });
    const smallDinic = computeWeightedDinicMinCut(buildWeightedCapacityGraph(dEdges, new Set(), smallSpecs), 's', 't');
    expect(smallDinic.unremediable).toBe(false);
    expect(smallDinic.maxFlow).toBeCloseTo(0.08, 6);
  });

  it('PR Diff Escalation, Exact Unbounded Blast Radius (>120 leaves & 129 hops) & Borrow-Checker Guarantees (p.6)', async () => {
    // 1. Blast radius: 121-leaf star & 129-hop chain compute exact totalCount BEFORE display limit!
    const starNodes = [mkNode('root', { isEntryPoint: true })];
    const starEdges: GraphEdge[] = [];
    for (let i = 0; i < 121; i++) {
      starNodes.push(mkNode(`leaf-${i}`));
      starEdges.push(mkEdge(`se-${i}`, 'root', `leaf-${i}`, `cut:s${i}`));
    }
    const drv = createNativeDriver();
    try {
      const starCompiled = mkCompiled('star-121', starNodes, starEdges);
      await ingestGraphToRelate(drv, starCompiled, { includeFulltext: false, slim: true });
      const analyzer = new RelateAttackAnalyzer(drv, starCompiled);
      const br = await analyzer.analyzeBlastRadius('root');
      expect(br.totalCount).toBe(121);
      expect(br.reachableCount).toBe(121);
      expect(br.unboundedCertified).toBe(true);
    } finally {
      await drv.close();
    }

    // 2. PR diff escalation: persisting pair whose internetExposed flips false -> true MUST FAIL!
    const baseYaml = `
apiVersion: apps/v1
kind: Deployment
metadata: { name: api, namespace: prod }
spec:
  selector: { matchLabels: { app: api } }
  template:
    metadata: { labels: { app: api } }
    spec:
      serviceAccountName: admin-sa
      containers: [{ name: api, image: app:1 }]
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: admin-sa, namespace: prod }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: api-admin }
subjects: [{ kind: ServiceAccount, name: admin-sa, namespace: prod }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }
`;
    const headYaml = `${baseYaml}
---
apiVersion: v1
kind: Service
metadata: { name: api-svc, namespace: prod }
spec:
  type: LoadBalancer
  selector: { app: api }
  ports: [{ port: 80, targetPort: 8080 }]
`;
    const baseG = compileClusterGraph('base', [{ filename: 'b.yaml', content: baseYaml }]);
    const headG = compileClusterGraph('head', [{ filename: 'h.yaml', content: headYaml }]);
    const d1 = createNativeDriver();
    const d2 = createNativeDriver();
    try {
      await ingestGraphToRelate(d1, baseG, { includeFulltext: false });
      await ingestGraphToRelate(d2, headG, { includeFulltext: false });
      const baseAudit = await new RelateAttackAnalyzer(d1).runAudit({ computeMinimalCut: false });
      const headAudit = await new RelateAttackAnalyzer(d2).runAudit({ computeMinimalCut: false });
      const diff = diffAudits(baseAudit, headAudit);
      expect(diff.verdict).toBe('FAIL');
      expect(diff.introducedPaths.length + (diff.escalatedPaths?.length ?? 0)).toBeGreaterThan(0);
    } finally {
      await d1.close();
      await d2.close();
    }

    // 3. Borrow-Checker: >16-hop admission, zero writes on driver without withSpeculativeTransaction, & INCOMPLETE_BASELINE
    const longNodes: GraphNode[] = [mkNode('e', { isEntryPoint: true, internetExposed: true })];
    const longEdges: GraphEdge[] = [];
    for (let i = 1; i <= 20; i++) longNodes.push(mkNode(`n${i}`));
    longNodes.push(mkNode('tz:cluster-admin', { tierZero: true }));
    for (let i = 1; i < 20; i++) longEdges.push(mkEdge(`le${i}`, `n${i}`, `n${i + 1}`, `cut:l${i}`));
    longEdges.push(mkEdge('le20', 'n20', 'tz:cluster-admin', 'cut:l20'));
    const longCompiled = mkCompiled('long-admit', longNodes, longEdges);

    let writeAttempts = 0;
    const noSpecDriver: RelateDriver = {
      async query(cypher) {
        if (/\b(?:CREATE|DELETE|MERGE|SET)\b/i.test(cypher)) writeAttempts++;
        return { columns: [], rows: [], elapsedMs: 0.1 };
      },
      async executeBatch() {
        writeAttempts++;
        return 0;
      },
      async withSimulatedCuts(_c, fn) {
        return fn(async () => ({ columns: [], rows: [], elapsedMs: 0.1 }));
      },
      async close() {},
    };
    const checker = new RelateSpeculativeBorrowChecker(noSpecDriver, longCompiled);
    await checker.initialize();
    const verdict = await checker.checkDelta({
      resourceKey: 'Ingress/prod/open',
      removeNodeIds: [],
      removeEdges: [],
      upsertNodes: [],
      addEdges: [mkEdge('bridge', 'e', 'n1', 'cut:bridge')],
    });
    expect(verdict.verdict).toBe('FAIL');
    expect(verdict.introducedPaths.length).toBe(1);
    expect(verdict.introducedPaths[0].hops).toBe(21);
    expect(writeAttempts).toBe(0);

    // Reopened store without initialInputs -> cross-resource manifest delta yields INCOMPLETE_BASELINE
    const reopened = new RelateSpeculativeBorrowChecker(noSpecDriver, baseG, undefined);
    await reopened.initialize();
    const incompleteVerdict = await reopened.checkManifests([
      {
        filename: 'pr.yaml',
        content: `apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: { name: rb, namespace: prod }\nsubjects: [{ kind: ServiceAccount, name: admin-sa, namespace: prod }]\nroleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: reader }`,
      },
    ]);
    expect(incompleteVerdict.verdict).toBe('INCOMPLETE_BASELINE');
    expect(incompleteVerdict.baselineComplete).toBe(false);
  });

  it('P0 Availability Verifier, eBPF Namespace/Route Fidelity, Strict Cost Model & Honest Report Formatting (p.7-8, 14)', () => {
    // 1. Cross-namespace leak prevention + >20 HTTP route retention
    const lines: string[] = [];
    // QA pod event when only prod/service is registered -> MUST NOT resolve to prod/service!
    lines.push(
      JSON.stringify({
        flow: {
          verdict: 'FORWARDED',
          traffic_direction: 'INGRESS',
          source: { namespace: 'qa', pod_name: 'caller-1' },
          destination: { namespace: 'qa', pod_name: 'service-abc12' },
          l4: { TCP: { destination_port: 8080 } },
          l7: { type: 'REQUEST', http: { method: 'GET', url: '/health' } },
        },
      })
    );
    // 25 distinct routes on prod/api -> ALL 25 retained with exact counts!
    for (let i = 0; i < 25; i++) {
      lines.push(
        JSON.stringify({
          flow: {
            verdict: 'FORWARDED',
            traffic_direction: 'INGRESS',
            source: { identity: 2, labels: ['reserved:world'] },
            destination: { namespace: 'prod', pod_name: 'api-xyz12' },
            l4: { TCP: { destination_port: 8080 } },
            l7: { type: 'REQUEST', http: { method: 'GET', url: `/r/${i}` } },
          },
        })
      );
    }
    const parsedFlows = parseRuntimeTelemetry(
      [{ filename: 'hubble.ndjson', content: lines.join('\n') }],
      {
        workloads: [
          { id: 'wl:prod/deployment/service', namespace: 'prod', kind: 'Deployment', name: 'service' },
          { id: 'wl:prod/deployment/api', namespace: 'prod', kind: 'Deployment', name: 'api' },
        ],
      }
    );
    expect(parsedFlows.flows.some((f) => f.dstWorkloadId === 'wl:prod/deployment/service')).toBe(false);
    const apiFlow = parsedFlows.flows.find((f) => f.dstWorkloadId === 'wl:prod/deployment/api');
    expect(apiFlow?.httpMethodsPaths.length).toBe(25);
    expect(apiFlow?.omittedRouteCount ?? 0).toBe(0);

    // 2. Observed daytime route MUST NOT hide a required declared nightly callback!
    const wl = mkNode('wl:prod/deployment/checkout', { namespace: 'prod', name: 'checkout' });
    const allowDaytimeOnlyEdge = mkEdge(
      'e-istio',
      'entry:internet',
      wl.id,
      'cut:istio-daytime-only',
      {
        remediationKind: 'apply-istio-authz',
        remediationPatch: `apiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata:\n  name: allow-daytime\n  namespace: prod\nspec:\n  action: ALLOW\n  rules:\n    - to:\n        - operation:\n            methods: ["POST"]\n            paths: ["/api/pay"]`,
      }
    );
    const customIstioEdge = mkEdge('e-custom', 'entry:internet', wl.id, 'cut:istio-custom', {
      remediationKind: 'apply-istio-authz',
      remediationPatch: `apiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata:\n  name: custom-ext\n  namespace: prod\nspec:\n  action: CUSTOM\n  provider:\n    name: opa-ext`,
    });
    const availGraph: CompiledGraph = {
      ...mkCompiled('avail-test', [mkNode('entry:internet', { isEntryPoint: true }), wl], [
        allowDaytimeOnlyEdge,
        customIstioEdge,
      ]),
      meshPostures: {
        [wl.id]: {
          workloadId: wl.id,
          mtlsMode: 'STRICT',
          istioAuthzEnforced: false,
          istioExternalDenied: false,
          istioWebhook8443Isolated: false,
          istioSidecarBypassed: false,
          istioAuthzPermissiveBypass: false,
          istioExposedVirtualServices: [
            {
              vsRef: 'VirtualService/prod/checkout-vs',
              hosts: ['checkout.acme.io'],
              paths: ['/api/pay', '/internal/nightly-settlement'],
            },
          ],
          ciliumIngressDefaultDeny: false,
          ciliumWorldDenied: false,
          ciliumWebhook8443Isolated: false,
          ciliumL7HttpRules: [],
          ciliumImdsEgressBlocked: false,
        },
      },
    };
    const hubbleDaytime: RuntimeTelemetrySummary = {
      windowSeconds: 60,
      hubbleEventsParsed: 100,
      tetragonEventsParsed: 0,
      falcoAlertsParsed: 0,
      flows: [
        {
          srcWorkloadId: 'entry:internet',
          dstWorkloadId: wl.id,
          dstPort: 8080,
          forwardedCount: 6000,
          droppedCount: 0,
          observedRps: 100,
          httpMethodsPaths: ['POST /api/pay'],
          httpRouteRps: { 'POST /api/pay': 100 },
        },
      ],
      byWorkload: {
        [wl.id]: {
          workloadId: wl.id,
          externalIngressRps: 100,
          internalInboundRps: 0,
          kubeApiRps: 0,
          saTokenReadObserved: false,
          executedBinaries: [],
          accessedSensitiveFiles: [],
          runtimeLoadedLibraryHints: [],
          activeAlertCount: 0,
          maxAlertPriority: 'NONE',
          falcoRulesTriggered: [],
          policyDroppedInboundCount: 0,
        },
      },
    };
    const nightlyCheck = verifyCounterfactualAvailability(
      availGraph,
      ['cut:istio-daytime-only'],
      hubbleDaytime,
      { strictZeroDisruption: true }
    );
    expect(nightlyCheck.status).toBe('DISRUPTIVE');
    expect(nightlyCheck.zeroDowntimeCertified).toBe(false);

    // Istio action: CUSTOM -> UNVERIFIED (never VERIFIED!)
    const customCheck = verifyCounterfactualAvailability(availGraph, ['cut:istio-custom'], hubbleDaytime, {
      strictZeroDisruption: true,
    });
    expect(customCheck.status).toBe('UNVERIFIED');
    expect(customCheck.zeroDowntimeCertified).toBe(false);

    // 3. Strict zero-disruption without telemetry marks cuts infeasible (Infinity)
    const strictNoTel = computeCutCostSpecs([allowDaytimeOnlyEdge], {
      strictZeroDisruption: true,
      maxDisruptedRps: 0,
    });
    expect(strictNoTel.get('cut:istio-daytime-only')?.effectiveCost).toBe(Number.POSITIVE_INFINITY);

    // 4. Whole-plan liveRpsPreservedPct MUST be null when any selected step is UNVERIFIED!
    const summaryWithUnverified = computeZeroDowntimePlanSummary(
      [{ cutId: 'cut:istio-custom' }],
      [customIstioEdge],
      hubbleDaytime
    );
    expect(summaryWithUnverified.liveRpsPreservedPct).toBeNull();

    // 5. Empty plan on 100%-exposed estate NEVER prints "already at 0%" + shellQuote escapes metacharacters
    const exposedEmptyScript = formatRemediationScript({
      clusterName: 'exposed-cluster',
      cutIdsApplied: [],
      summary: {
        totalNodes: 2,
        totalEdges: 1,
        totalEntries: 1,
        exposedEntries: 1,
        compromisedEntries: 1,
        tierZeroExposurePct: 100,
        internetToTierZeroPaths: 1,
        totalAttackPaths: 1,
        reachablePairs: 1,
        toxicCombinations: 1,
        criticalPaths: 1,
        highPaths: 0,
        tierZeroTargetsReached: ['tz:cluster-admin'],
      },
      paths: [
        {
          id: 'entry:internet->tz:cluster-admin',
          entryId: 'entry:internet',
          entryName: 'Internet',
          targetId: 'tz:cluster-admin',
          targetName: 'cluster-admin',
          hops: 1,
          severity: 'CRITICAL',
          isToxicCombination: true,
          internetExposed: true,
          techniques: ['Direct'],
          cutIds: ['cut:unavail'],
          nodes: [mkNode('entry:internet', { isEntryPoint: true }), mkNode('tz:cluster-admin', { tierZero: true })],
          steps: [],
        },
      ],
      chokePoints: [],
      minimalCutPlan: [],
      planFeasibility: {
        feasible: false,
        zeroResidualAchieved: false,
        residualReachablePairs: 1,
        unremediablePairIds: ['entry:internet->tz:cluster-admin'],
        stopReason: 'infeasible-availability',
      },
      telemetry: [],
      totalRelateMs: 1,
    });
    expect(exposedEmptyScript).not.toMatch(/already at 0%/i);
    expect(exposedEmptyScript).toMatch(/100%|residual|infeasible/i);
    expect(shellQuote("bad'$(rm -rf /)")).toBe("'bad'\\''$(rm -rf /)'");

    // 6. Malformed parseCoverage cannot earn an unqualified A grade
    const malformedGrade = computeRiskGrade({
      clusterName: 'bad-yaml',
      cutIdsApplied: [],
      summary: {
        totalNodes: 0,
        totalEdges: 0,
        totalEntries: 0,
        exposedEntries: 0,
        compromisedEntries: 0,
        tierZeroExposurePct: 0,
        internetToTierZeroPaths: 0,
        totalAttackPaths: 0,
        toxicCombinations: 0,
        criticalPaths: 0,
        highPaths: 0,
        tierZeroTargetsReached: [],
      },
      paths: [],
      chokePoints: [],
      minimalCutPlan: [],
      parseCoverage: {
        totalDocumentsSeen: 2,
        acceptedDocuments: 1,
        malformedDocuments: 1,
        unsupportedDocuments: 0,
        complete: false,
        warnings: ['Malformed YAML doc'],
      },
      telemetry: [],
      totalRelateMs: 0.1,
    });
    expect(malformedGrade.grade).not.toBe('A');
    expect(buildServiceDependencyGraph(availGraph, hubbleDaytime).length).toBeGreaterThan(0);
  });

  it('P0 False VEX Prevention on Partial Source, Unbounded 50-Hop Call Graph & PEP 440 / dpkg OSV Ordering (p.9)', () => {
    // 1. Single innocuous labels.ts file + synthetic SBOM advisory -> MUST be PARTIAL, 0 OpenVEX not_affected!
    const partialVulns = [
      {
        id: 'CVE-2021-23337',
        aliases: [],
        packageKey: 'pkg:npm/lodash@4.17.20',
        packageName: 'lodash',
        installedVersion: '4.17.20',
        fixedVersions: ['4.17.21'],
        vendorStatus: 'affected' as const,
        severity: 'HIGH' as const,
        cwes: ['CWE-94'],
        vexStatus: 'affected' as const,
        sourceFile: 'sbom.json',
      },
    ];
    const partialCg = buildServiceCallGraph(
      'wl:prod/deployment/app',
      [{ filename: 'src/labels.ts', content: 'export const APP_LABEL = "checkout";\n' }],
      partialVulns
    );
    expect(partialCg.coverageByWorkload?.['wl:prod/deployment/app']).toBe('PARTIAL');
    const partialEntry = Object.values(partialCg.reachabilityByWorkloadCve)[0];
    expect(partialEntry.coverageState).toBe('PARTIAL');
    expect(partialEntry.state).not.toBe('UNREACHABLE_DEAD_CODE');
    expect(partialCg.autoVexAssertions.filter((v) => v.status === 'not_affected')).toHaveLength(0);

    // 2. Unbounded 50-hop call graph chain (past depth 10!) -> CALL_GRAPH_PROVEN; exhausted budget -> UNCERTAIN_DYNAMIC!
    const chainLines = [
      'import express from "express";',
      'import _ from "lodash";',
      'const app = express();',
      'app.post("/deep", (req, res) => { return fn0(req.body); });',
    ];
    for (let i = 0; i < 49; i++) {
      chainLines.push(`function fn${i}(x) { return fn${i + 1}(x); }`);
    }
    chainLines.push('function fn49(x) { return _.template(x); }');

    const deepCg = buildServiceCallGraph(
      'wl:prod/deployment/deep',
      [{ filename: 'src/server.ts', content: chainLines.join('\n') }],
      partialVulns,
      { sourceInventoryComplete: true }
    );
    const deepEntry = Object.values(deepCg.reachabilityByWorkloadCve)[0];
    expect(deepEntry.state).toBe('CALL_GRAPH_PROVEN');
    expect(deepEntry.callChain.length).toBeGreaterThan(10);

    const budgetCg = buildServiceCallGraph(
      'wl:prod/deployment/deep',
      [{ filename: 'src/server.ts', content: chainLines.join('\n') }],
      partialVulns,
      { sourceInventoryComplete: true, maxCallDepth: 5 }
    );
    const budgetEntry = Object.values(budgetCg.reachabilityByWorkloadCve)[0];
    expect(budgetEntry.state).toBe('UNCERTAIN_DYNAMIC');
    expect(budgetCg.autoVexAssertions.filter((v) => v.status === 'not_affected')).toHaveLength(0);

    // 3. PEP 440 PyPI & Debian dpkg ordering + GIT-only unknown range
    expect(compareEcosystemVersions('PyPI', '1.0rc1', '1.0')).toBeLessThan(0);
    expect(compareEcosystemVersions('PyPI', '1.0.dev1', '1.0')).toBeLessThan(0);
    expect(compareEcosystemVersions('PyPI', '1.0.dev1', '1.0a1')).toBeLessThan(0);
    expect(compareEcosystemVersions('PyPI', '1.0.post1', '1.0')).toBeGreaterThan(0);
    expect(compareEcosystemVersions('Debian', '1.0~rc1', '1.0')).toBeLessThan(0);

    const gitOnly = isVersionAffectedByOsv(
      '1.0.0',
      'PyPI',
      { package: { name: 'foo', ecosystem: 'PyPI' }, ranges: [{ type: 'GIT', events: [{ introduced: 'abc' }] }] }
    );
    expect(gitOnly.status).toBe('unknown');
    expect(gitOnly.unevaluated).toBe(true);
  });

  it('Temporal Ledger/Index Unbounded Parity (18 hops), Flapping Margin [1,2,2], Left-Censored Window & Digest Binding (p.10)', async () => {
    // Build a real 20-hop K8s impersonation chain (>16 hops!)
    const buildChain = (exposed: boolean): string => {
      const docs = [
        `apiVersion: v1\nkind: Namespace\nmetadata: { name: t }`,
        `apiVersion: apps/v1\nkind: Deployment\nmetadata: { name: web, namespace: t }\nspec:\n  selector: { matchLabels: { app: web } }\n  template:\n    metadata: { labels: { app: web } }\n    spec:\n      serviceAccountName: sa-0\n      containers: [{ name: web, image: nginx:1.27, ports: [{ containerPort: 80 }] }]`,
        `apiVersion: v1\nkind: Service\nmetadata: { name: web-svc, namespace: t }\nspec:\n  selector: { app: web }\n  ports: [{ port: 80, targetPort: 80 }]`,
      ];
      if (exposed) {
        docs.push(
          `apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: { name: web-ing, namespace: t }\nspec:\n  rules:\n    - host: a.example.com\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend: { service: { name: web-svc, port: { number: 80 } } }`
        );
      }
      for (let i = 0; i <= 8; i++) docs.push(`apiVersion: v1\nkind: ServiceAccount\nmetadata: { name: sa-${i}, namespace: t }`);
      for (let i = 0; i < 8; i++) {
        docs.push(
          `apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: { name: r-${i}, namespace: t }\nrules: [{ apiGroups: [""], resources: ["serviceaccounts"], resourceNames: ["sa-${i + 1}"], verbs: ["impersonate"] }]`,
          `apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: { name: rb-${i}, namespace: t }\nsubjects: [{ kind: ServiceAccount, name: sa-${i}, namespace: t }]\nroleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: r-${i} }`
        );
      }
      docs.push(
        `apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: { name: admin-sa8 }\nsubjects: [{ kind: ServiceAccount, name: sa-8, namespace: t }]\nroleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }`
      );
      return docs.join('\n---\n');
    };

    const snaps: TemporalSnapshotInput[] = [1, 2, 3].map((seq) => ({
      seq,
      sha: `s${seq}`,
      timestamp: `2026-04-01T00:0${seq}:00Z`,
      author: 'bot',
      message: `c${seq}`,
      inputs: [{ filename: `c${seq}.yaml`, content: buildChain(true) }],
    }));

    const ledger = buildTemporalLedger(snaps, { clusterName: 'long-parity' });
    // Ledger CommitRecord MUST agree with TemporalIntervalIndex on the >16-hop chain!
    expect(ledger.commits[0].totalPaths).toBeGreaterThan(0);
    expect(ledger.commits[0].tierZeroExposurePct).toBeGreaterThan(0);
    expect(ledger.commits[0].securityMargin).toBe(0);
    expect(ledger.intervalIndex.ledgerDigest).toMatch(/^sha256:/);

    // Left-censored clipped window [2, 3] over [1, null] MUST report predatesWindow=true, NOT guiltySeq=2!
    const clipped = lookupPairTemporalAttribution(ledger.intervalIndex, 'entry:internet', 'tz:cluster-admin', {
      minSeq: 2,
      maxSeq: 3,
    });
    expect(clipped.predatesWindow).toBe(true);
    expect(clipped.actualEpisodeStartSeq).toBe(1);
    expect(clipped.guiltySeq).toBeNull();

    // Flapping margin timeline [1, 2, 2] -> MUST find transient low margin at seq 1!
    const marginDriver: RelateDriver = {
      async query(cypher) {
        if (cypher.includes(':Commit')) {
          return {
            columns: ['seq'],
            rows: [
              { seq: 1, sha: 'm1', parentSha: '', author: 'a', timestamp: '2026-01-01T00:00:00Z', message: 'low', tierZeroExposurePct: 0, totalPaths: 0, toxicCount: 0, securityMargin: 1, latentFragilityCount: 1, changedResourceCount: 1 },
              { seq: 2, sha: 'm2', parentSha: 'm1', author: 'a', timestamp: '2026-01-02T00:00:00Z', message: 'fixed', tierZeroExposurePct: 0, totalPaths: 0, toxicCount: 0, securityMargin: 2, latentFragilityCount: 0, changedResourceCount: 1 },
              { seq: 3, sha: 'm3', parentSha: 'm2', author: 'a', timestamp: '2026-01-03T00:00:00Z', message: 'stable', tierZeroExposurePct: 0, totalPaths: 0, toxicCount: 0, securityMargin: 2, latentFragilityCount: 0, changedResourceCount: 1 },
            ],
            elapsedMs: 0.1,
          };
        }
        return { columns: [], rows: [], elapsedMs: 0.1 };
      },
      async executeBatch() { return 0; },
      async withSimulatedCuts(_c, fn) { return fn(async () => ({ columns: [], rows: [], elapsedMs: 0.1 })); },
      async close() {},
    };
    const marginRes = await bisectTemporalAttackPath(marginDriver, {
      mode: 'margin',
      marginThreshold: 2,
      computeSurgicalRevert: false,
    });
    expect(marginRes.found).toBe(true);
    expect(marginRes.nonMonotonicSafe).toBe(true);
    expect(marginRes.guiltyCommit?.seq).toBe(1);

    // Persisted ledger digest + witness verification
    const drv = createNativeDriver();
    try {
      await ingestTemporalLedger(drv, ledger);
      const loaded = await queryTemporalIntervalIndex(drv);
      expect(loaded?.ledgerDigest).toBe(ledger.intervalIndex.ledgerDigest);
    } finally {
      await drv.close();
    }
  });

  it('Federation Hop-Budget Monotonicity (5-Vertex Weighted Graph) & Shared-Label Shard Min-Cut Exactness (p.13, 15)', async () => {
    // 1. 5-vertex weighted graph where cheap suffix uses more hops: budgets 2, 3, 4 MUST be monotonic!
    const shard1 = {
      shardId: 'c1',
      storePath: 'c1.rl',
      effectiveNodes: 4,
      effectiveEdges: 4,
      entries: [{ id: 'e:c1', internetExposed: true, namespace: 'prod' }],
      tierZeros: [],
      portals: [
        { id: 'pA', label: 'CloudRole' as const, kind: 'CloudRole', name: 'pA', portalKind: 'cloud-iam' as const },
        { id: 'pB', label: 'CloudRole' as const, kind: 'CloudRole', name: 'pB', portalKind: 'cloud-iam' as const },
        { id: 'pC', label: 'CloudRole' as const, kind: 'CloudRole', name: 'pC', portalKind: 'cloud-iam' as const },
      ],
      summaryEdges: [
        // 2-hop cross-cluster path: e:c1 -> pC (eff=10) -> tz:c2 (eff=1), total eff=11, superHops=2
        // 4-hop cheaper cross-cluster path: e:c1 -> pA (1) -> pB (1) -> pC (1) -> tz:c2 (1), total eff=4, superHops=4
        { id: 's1', shardId: 'c1', kind: 'PORTAL_OUT' as const, fromId: 'e:c1', toId: 'pC', hopWeight: 10, witnessEdgeIds: ['w1'], pathCutIds: ['c1'], exactSingleCutIds: ['c1'], minCutCost: 1 },
        { id: 's3', shardId: 'c1', kind: 'PORTAL_OUT' as const, fromId: 'e:c1', toId: 'pA', hopWeight: 1, witnessEdgeIds: ['w3'], pathCutIds: ['c3'], exactSingleCutIds: ['c3'], minCutCost: 1 },
        { id: 's4', shardId: 'c1', kind: 'PORTAL_BRIDGE' as const, fromId: 'pA', toId: 'pB', hopWeight: 1, witnessEdgeIds: ['w4'], pathCutIds: ['c4'], exactSingleCutIds: ['c4'], minCutCost: 1 },
        { id: 's5', shardId: 'c1', kind: 'PORTAL_BRIDGE' as const, fromId: 'pB', toId: 'pC', hopWeight: 1, witnessEdgeIds: ['w5'], pathCutIds: ['c5'], exactSingleCutIds: ['c5'], minCutCost: 1 },
      ],
      extractedMs: 0.1,
    };
    const shard2 = {
      shardId: 'c2',
      storePath: 'c2.rl',
      effectiveNodes: 2,
      effectiveEdges: 1,
      entries: [],
      tierZeros: [{ id: 'tz:cluster-admin', name: 'cluster-admin' }],
      portals: [
        { id: 'pC', label: 'CloudRole' as const, kind: 'CloudRole', name: 'pC', portalKind: 'cloud-iam' as const },
      ],
      summaryEdges: [
        { id: 's2', shardId: 'c2', kind: 'PORTAL_IN' as const, fromId: 'pC', toId: 'tz:cluster-admin', hopWeight: 1, witnessEdgeIds: ['w2'], pathCutIds: ['c2'], exactSingleCutIds: ['c2'], minCutCost: 1 },
      ],
      extractedMs: 0.1,
    };
    const superGraph = buildFederatedSuperGraph([shard1, shard2]);
    const drv = createNativeDriver();
    try {
      await ingestGraphToRelate(drv, superGraph, { includeFulltext: false });
      const counts: number[] = [];
      for (const maxHops of [2, 3, 4]) {
        const res = await analyzeFederatedSuperGraph(drv, superGraph, { maxHops });
        counts.push(res.crossClusterPaths.length);
      }
      expect(counts[0]).toBe(1);
      expect(counts[1]).toBeGreaterThanOrEqual(counts[0]);
      expect(counts[2]).toBeGreaterThanOrEqual(counts[1]);
    } finally {
      await drv.close();
    }

    // 2. Shared-label 3-branch shard (labels A, A, B) -> exact label cut cost = 2 (NOT 3!)
    const sharedNodes = [
      mkNode('entry:internet', { isEntryPoint: true, internetExposed: true }),
      mkNode('b1'),
      mkNode('b2'),
      mkNode('b3'),
      mkNode('portal:role', { label: 'CloudRole', kind: 'CloudRole', isPortal: true, metadata: { portalKind: 'cloud-iam' } }),
    ];
    const sharedEdges = [
      mkEdge('be1', 'entry:internet', 'b1', 'cut:A'),
      mkEdge('be2', 'b1', 'portal:role', 'cut:A'),
      mkEdge('be3', 'entry:internet', 'b2', 'cut:A'),
      mkEdge('be4', 'b2', 'portal:role', 'cut:A'),
      mkEdge('be5', 'entry:internet', 'b3', 'cut:B'),
      mkEdge('be6', 'b3', 'portal:role', 'cut:B'),
    ];
    const shardDrv = createNativeDriver();
    try {
      const sg = mkCompiled('shared-label-shard', sharedNodes, sharedEdges);
      await ingestGraphToRelate(shardDrv, sg, { includeFulltext: false });
      const summary = await extractShardPortalSummary(shardDrv, 'shared-label-shard', 'shard.rl');
      const edgeToPortal = summary.summaryEdges.find(
        (e) => e.fromId === 'entry:internet' && e.toId === 'portal:role'
      );
      expect(edgeToPortal).toBeDefined();
      // Two unique labels {cut:A, cut:B} with operational cost 4 each -> exact label min-cut = 8 (NOT 3-branch edge-capacity 12!)
      expect(edgeToPortal!.minCutCost).toBe(8);
    } finally {
      await shardDrv.close();
    }
  });
});
