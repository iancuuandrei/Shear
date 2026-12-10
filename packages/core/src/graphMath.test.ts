import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { NativeRelateDriver } from '../../cli/src/driver.js';
import { ingestGraphToRelate } from './cypher/engine.js';
import { CYPHER_QUERIES } from './cypher/queries.js';
import { sequenceAnytimeRiskIntegral } from './engine/anytimeSequencer.js';
import { compileClusterGraph } from './engine/compiler.js';
import { runCostAwareMinimalCut } from './engine/costAwareSolver.js';
import { computeCutCostSpecs } from './engine/costModel.js';
import {
  computeAttackDominators,
  computeDominatorTree,
  findTarjanBridges,
  pruneCandidatesByDominators,
} from './engine/dominators.js';
import { runParallelSafeCelf } from './engine/parallelSafeCelf.js';
import {
  ALL_LATENT_GUARD_KINDS,
  analyzeSecurityMargin,
  extractLatentGuards,
  verifyFragileGuardsWithMvcc,
} from './engine/securityMargin.js';
import type {
  AttackEdgeKind,
  AttackPath,
  CompiledGraph,
  CostAwareMinimalCutStep,
  GraphEdge,
  GraphNode,
  LatentGuardEdge,
  RelateDriver,
  RemediationKind,
  Severity,
} from './model/types.js';
import { parseManifests } from './parser/k8sParser.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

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
  opts?: {
    cutId?: string;
    kind?: AttackEdgeKind;
    layer?: GraphEdge['layer'];
    severity?: Severity;
    remediable?: boolean;
    remediationKind?: RemediationKind | 'none';
    remediationTitle?: string;
    remediationCost?: number;
  }
): GraphEdge {
  const cutId = opts?.cutId ?? `cut:${id}`;
  return {
    id,
    from,
    to,
    kind: opts?.kind ?? 'BOUND_TO_ROLE',
    layer: opts?.layer ?? 'rbac',
    technique: opts?.kind ?? 'BOUND_TO_ROLE',
    mitreId: 'T1078',
    severity: opts?.severity ?? 'CRITICAL',
    weight: 1,
    remediable: opts?.remediable ?? true,
    cutId,
    remediationKind: opts?.remediationKind ?? 'narrow-role-rule',
    remediationTitle: opts?.remediationTitle ?? `Fix ${cutId}`,
    remediationSummary: `Remediate ${cutId}`,
    remediationPatch: `kubectl delete ${cutId}`,
    reason: `Edge ${id}`,
    sourceFile: 'test.yaml',
    sourceLine: 10,
    resourceRef: cutId,
    remediationCost: opts?.remediationCost,
  };
}

function makeCompiledGraph(
  name: string,
  nodes: GraphNode[],
  edges: GraphEdge[],
  extra?: Partial<CompiledGraph>
): CompiledGraph {
  return {
    name,
    nodes,
    edges,
    stats: {
      resourcesParsed: nodes.length,
      namespaces: 1,
      workloads: nodes.filter((n) => n.label === 'Workload').length,
      principals: nodes.filter((n) => n.label === 'Principal').length,
      roles: nodes.filter((n) => n.label === 'Role').length,
      secrets: nodes.filter((n) => n.label === 'Secret').length,
      cloudRoles: nodes.filter((n) => n.label === 'CloudRole').length,
      tierZeroCount: nodes.filter((n) => n.tierZero).length,
      internetExposedCount: nodes.filter((n) => n.internetExposed).length,
      parseMs: 0,
      compileMs: 0,
    },
    warnings: [],
    ...extra,
  };
}

function buildCaches(graph: CompiledGraph): {
  nodeCache: Map<string, GraphNode>;
  edgeCache: Map<string, GraphEdge>;
  cutFromMap: Map<string, string[]>;
} {
  const nodeCache = new Map(graph.nodes.map((n) => [n.id, n]));
  const edgeCache = new Map(graph.edges.map((e) => [e.id, e]));
  const cutFromSets = new Map<string, Set<string>>();
  for (const e of graph.edges) {
    let s = cutFromSets.get(e.cutId);
    if (!s) {
      s = new Set<string>();
      cutFromSets.set(e.cutId, s);
    }
    s.add(e.from);
  }
  const cutFromMap = new Map<string, string[]>();
  for (const [cid, s] of cutFromSets.entries()) cutFromMap.set(cid, [...s]);
  return { nodeCache, edgeCache, cutFromMap };
}

/**
 * Independent brute-force reachability oracle for exact dominator set verification:
 * `u` dominates `v` from `root` iff `v` is reachable from `root` AND removing `u`
 * makes `v` unreachable from `root` (with `u === v` trivially dominating itself).
 */
function bruteForceDominatorSets(
  root: string,
  nodeIds: string[],
  edges: Array<{ from: string; to: string }>
): Record<string, Set<string>> {
  const adj = new Map<string, string[]>();
  for (const id of nodeIds) adj.set(id, []);
  for (const e of edges) {
    if (!adj.has(e.from)) adj.set(e.from, []);
    if (!adj.has(e.to)) adj.set(e.to, []);
    adj.get(e.from)!.push(e.to);
  }

  const reachableWithout = (banned: string | null): Set<string> => {
    const visited = new Set<string>();
    if (banned === root) return visited;
    const queue = [root];
    visited.add(root);
    while (queue.length > 0) {
      const cur = queue.shift()!;
      for (const nxt of adj.get(cur) ?? []) {
        if (nxt === banned || visited.has(nxt)) continue;
        visited.add(nxt);
        queue.push(nxt);
      }
    }
    return visited;
  };

  const baseReachable = reachableWithout(null);
  const domSets: Record<string, Set<string>> = {};
  for (const v of baseReachable) domSets[v] = new Set([v]);

  for (const u of baseReachable) {
    const withoutU = reachableWithout(u);
    for (const v of baseReachable) {
      if (!withoutU.has(v)) {
        domSets[v].add(u);
      }
    }
  }
  return domSets;
}

/** Independent brute-force undirected edge-removal bridge oracle. */
function bruteForceUndirectedBridges(
  nodeIds: string[],
  edges: Array<{ id: string; from: string; to: string }>
): Set<string> {
  const countComponents = (skipEdgeId: string | null): number => {
    const adj = new Map<string, string[]>();
    for (const id of nodeIds) adj.set(id, []);
    for (const e of edges) {
      if (e.id === skipEdgeId || e.from === e.to) continue;
      adj.get(e.from)!.push(e.to);
      adj.get(e.to)!.push(e.from);
    }
    const vis = new Set<string>();
    let comps = 0;
    for (const id of nodeIds) {
      if (vis.has(id)) continue;
      comps++;
      const q = [id];
      vis.add(id);
      while (q.length > 0) {
        const cur = q.shift()!;
        for (const nxt of adj.get(cur) ?? []) {
          if (!vis.has(nxt)) {
            vis.add(nxt);
            q.push(nxt);
          }
        }
      }
    }
    return comps;
  };

  const base = countComponents(null);
  const bridges = new Set<string>();
  for (const e of edges) {
    if (countComponents(e.id) > base) bridges.add(e.id);
  }
  return bridges;
}

/** BFS shortest path helper for synthetic activePaths construction. */
function findShortestPathEdges(
  start: string,
  target: string,
  edges: GraphEdge[]
): { nodeIds: string[]; edgeIds: string[] } | null {
  const adj = new Map<string, GraphEdge[]>();
  for (const e of edges) {
    let list = adj.get(e.from);
    if (!list) {
      list = [];
      adj.set(e.from, list);
    }
    list.push(e);
  }
  const prevNode = new Map<string, string>();
  const prevEdge = new Map<string, string>();
  const vis = new Set<string>([start]);
  const q = [start];
  while (q.length > 0) {
    const cur = q.shift()!;
    if (cur === target) break;
    for (const e of adj.get(cur) ?? []) {
      if (!vis.has(e.to)) {
        vis.add(e.to);
        prevNode.set(e.to, cur);
        prevEdge.set(e.to, e.id);
        q.push(e.to);
      }
    }
  }
  if (!vis.has(target)) return null;
  const nodeIds: string[] = [target];
  const edgeIds: string[] = [];
  let cur = target;
  while (cur !== start) {
    edgeIds.push(prevEdge.get(cur)!);
    cur = prevNode.get(cur)!;
    nodeIds.push(cur);
  }
  nodeIds.reverse();
  edgeIds.reverse();
  return { nodeIds, edgeIds };
}

describe('Track 1: Dominator Theory, Security Margin (M*), Anytime Sequencing & Parallel MVCC', () => {
  describe('1. Lengauer-Tarjan Dominators, Post-Dominators & Tarjan Bridges (16 Topologies)', () => {
    const topologies: Array<{
      name: string;
      root: string;
      target: string;
      nodes: string[];
      edges: Array<[string, string]>;
    }> = [
      {
        name: '1. Linear serial chain',
        root: 's',
        target: 't',
        nodes: ['s', 'a', 'b', 'c', 't'],
        edges: [
          ['s', 'a'],
          ['a', 'b'],
          ['b', 'c'],
          ['c', 't'],
        ],
      },
      {
        name: '2. Classic symmetric diamond',
        root: 's',
        target: 't',
        nodes: ['s', 'a', 'b', 't'],
        edges: [
          ['s', 'a'],
          ['s', 'b'],
          ['a', 't'],
          ['b', 't'],
        ],
      },
      {
        name: '3. Asymmetric direct-shortcut diamond',
        root: 's',
        target: 't',
        nodes: ['s', 'a', 'b', 't'],
        edges: [
          ['s', 'a'],
          ['a', 'b'],
          ['b', 't'],
          ['s', 't'],
        ],
      },
      {
        name: '4. Nested double diamond with waist choke point',
        root: 's',
        target: 't',
        nodes: ['s', 'a1', 'b1', 'm', 'a2', 'b2', 't'],
        edges: [
          ['s', 'a1'],
          ['s', 'b1'],
          ['a1', 'm'],
          ['b1', 'm'],
          ['m', 'a2'],
          ['m', 'b2'],
          ['a2', 't'],
          ['b2', 't'],
        ],
      },
      {
        name: '5. Irreducible dual-entry cycle (non-reducible CFG)',
        root: 's',
        target: 't',
        nodes: ['s', 'a', 'b', 'c', 't'],
        edges: [
          ['s', 'a'],
          ['s', 'b'],
          ['a', 'b'],
          ['b', 'a'],
          ['a', 'c'],
          ['b', 'c'],
          ['c', 't'],
        ],
      },
      {
        name: '6. Self-loop + multi-hop back-edge cycle',
        root: 's',
        target: 't',
        nodes: ['s', 'a', 'b', 'c', 't'],
        edges: [
          ['s', 'a'],
          ['a', 'a'],
          ['a', 'b'],
          ['b', 'c'],
          ['c', 'a'],
          ['c', 't'],
        ],
      },
      {
        name: '7. Multi-branch fan-in funnel',
        root: 's',
        target: 't',
        nodes: ['s', 'x1', 'x2', 'x3', 'hub', 't'],
        edges: [
          ['s', 'x1'],
          ['s', 'x2'],
          ['s', 'x3'],
          ['x1', 'hub'],
          ['x2', 'hub'],
          ['x3', 'hub'],
          ['hub', 't'],
        ],
      },
      {
        name: '8. Multi-target fork with cross-edge',
        root: 's',
        target: 't',
        nodes: ['s', 'hub', 'p', 'q', 't', 'dead'],
        edges: [
          ['s', 'hub'],
          ['hub', 'p'],
          ['hub', 'q'],
          ['p', 't'],
          ['q', 't'],
          ['q', 'dead'],
        ],
      },
      {
        name: '9. Disconnected components & unreachable island',
        root: 's',
        target: 't',
        nodes: ['s', 'a', 't', 'island1', 'island2'],
        edges: [
          ['s', 'a'],
          ['a', 't'],
          ['island1', 'island2'],
          ['island2', 'island1'],
        ],
      },
      {
        name: '10. Double-bridge hourglass',
        root: 's',
        target: 't',
        nodes: ['s', 'u1', 'u2', 'x', 'y', 'z', 'v1', 'v2', 't'],
        edges: [
          ['s', 'u1'],
          ['s', 'u2'],
          ['u1', 'x'],
          ['u2', 'x'],
          ['x', 'y'],
          ['y', 'z'],
          ['z', 'v1'],
          ['z', 'v2'],
          ['v1', 't'],
          ['v2', 't'],
        ],
      },
      {
        name: '11. Cross-linked ladder mesh',
        root: 's',
        target: 't',
        nodes: ['s', 'a1', 'a2', 'b1', 'b2', 't'],
        edges: [
          ['s', 'a1'],
          ['s', 'b1'],
          ['a1', 'a2'],
          ['b1', 'b2'],
          ['a1', 'b2'],
          ['b1', 'a2'],
          ['a2', 't'],
          ['b2', 't'],
        ],
      },
      {
        name: '12. Parallel multi-edges between identical vertices',
        root: 's',
        target: 't',
        nodes: ['s', 'a', 'b', 't'],
        edges: [
          ['s', 'a'],
          ['s', 'a'],
          ['a', 'b'],
          ['b', 't'],
          ['b', 't'],
        ],
      },
      {
        name: '13. Deep 60-node chain with periodic back-edges',
        root: 'n0',
        target: 'n59',
        nodes: Array.from({ length: 60 }, (_, i) => `n${i}`),
        edges: [
          ...Array.from({ length: 59 }, (_, i): [string, string] => [`n${i}`, `n${i + 1}`]),
          ['n15', 'n5'],
          ['n35', 'n20'],
          ['n50', 'n40'],
        ],
      },
      {
        name: '14. Asymmetric partial bypass detour',
        root: 's',
        target: 't',
        nodes: ['s', 'e1', 'e2', 'x', 'bypass', 't'],
        edges: [
          ['s', 'e1'],
          ['s', 'e2'],
          ['e1', 'x'],
          ['e2', 'x'],
          ['e2', 'bypass'],
          ['x', 't'],
          ['bypass', 't'],
        ],
      },
      {
        name: '15. Lengauer-Tarjan classic textbook CFG',
        root: 'R',
        target: 'L',
        nodes: ['R', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L'],
        edges: [
          ['R', 'A'],
          ['R', 'B'],
          ['R', 'C'],
          ['A', 'D'],
          ['B', 'A'],
          ['B', 'D'],
          ['B', 'E'],
          ['C', 'F'],
          ['C', 'G'],
          ['D', 'L'],
          ['E', 'H'],
          ['F', 'I'],
          ['G', 'I'],
          ['G', 'J'],
          ['H', 'E'],
          ['H', 'K'],
          ['I', 'K'],
          ['J', 'I'],
          ['K', 'I'],
          ['K', 'R'],
          ['L', 'H'],
        ],
      },
      {
        name: '16. Star-of-rings RBAC mutual impersonation mesh',
        root: 's',
        target: 't',
        nodes: ['s', 'r1', 'r2', 'r3', 'r4', 'gate', 't'],
        edges: [
          ['s', 'r1'],
          ['r1', 'r2'],
          ['r2', 'r3'],
          ['r3', 'r4'],
          ['r4', 'r1'],
          ['r2', 'gate'],
          ['r4', 'gate'],
          ['gate', 't'],
        ],
      },
    ];

    it('matches brute-force forward dominator & reverse post-dominator oracles 100.0% across all 16 topologies', () => {
      expect(topologies.length).toBe(16);

      for (const topo of topologies) {
        const edgeObjs = topo.edges.map(([from, to], idx) => ({
          id: `e${idx}`,
          from,
          to,
        }));

        // Forward dominators
        const fwdFast = computeDominatorTree(topo.root, topo.nodes, edgeObjs);
        const fwdOracle = bruteForceDominatorSets(topo.root, topo.nodes, edgeObjs);
        expect(Object.keys(fwdFast.dominatorSets).sort(), `${topo.name} fwd keys`).toEqual(
          Object.keys(fwdOracle).sort()
        );
        for (const v of Object.keys(fwdOracle)) {
          expect(new Set(fwdFast.dominatorSets[v]), `${topo.name} fwd dom(${v})`).toEqual(
            fwdOracle[v]
          );
        }

        // Reverse post-dominators
        const revEdges = edgeObjs.map((e) => ({ from: e.to, to: e.from }));
        const revFast = computeDominatorTree(topo.target, topo.nodes, revEdges);
        const revOracle = bruteForceDominatorSets(topo.target, topo.nodes, revEdges);
        expect(Object.keys(revFast.dominatorSets).sort(), `${topo.name} pdom keys`).toEqual(
          Object.keys(revOracle).sort()
        );
        for (const v of Object.keys(revOracle)) {
          expect(new Set(revFast.dominatorSets[v]), `${topo.name} pdom(${v})`).toEqual(
            revOracle[v]
          );
        }

        // Undirected Tarjan bridges
        const gNodes = topo.nodes.map((id) => makeNode(id, 'Workload'));
        const gEdges = edgeObjs.map((e) => makeEdge(e.id, e.from, e.to));
        const tarjan = findTarjanBridges(gNodes, gEdges);
        const bridgeOracle = bruteForceUndirectedBridges(topo.nodes, edgeObjs);
        expect(tarjan.bridgeEdgeIds, `${topo.name} Tarjan bridges`).toEqual(bridgeOracle);
      }
    });

    it('certifies exact single-cut broken-pair counts & never falsely certifies coupled multi-edge partial cuts', () => {
      const nodes = [
        makeNode('e1', 'Workload', { isEntryPoint: true }),
        makeNode('e2', 'Workload', { isEntryPoint: true }),
        makeNode('a', 'Principal'),
        makeNode('b', 'Role'),
        makeNode('c', 'Role'),
        makeNode('tz:admin', 'CrownJewel', { tierZero: true }),
      ];
      // e1 -> a -(c_serial1)-> b -(c_serial2)-> tz:admin (serial chain: both exact & c_serial1 cheaper!)
      // e2 -> b -(c_coupled)-> tz:admin  AND  e2 -> c -(c_coupled)-> tz:admin (parallel branches sharing 1 cutId!)
      const edges = [
        makeEdge('e_e1_a', 'e1', 'a', { cutId: 'c_e1_a', remediationCost: 5 }),
        makeEdge('e_a_b', 'a', 'b', { cutId: 'c_serial1', remediationCost: 1 }),
        makeEdge('e_b_tz_1', 'b', 'tz:admin', { cutId: 'c_coupled', remediationCost: 2 }),
        makeEdge('e_e2_b', 'e2', 'b', { cutId: 'c_e2_b', remediationCost: 3 }),
        makeEdge('e_e2_c', 'e2', 'c', { cutId: 'c_e2_c', remediationCost: 3 }),
        makeEdge('e_c_tz', 'c', 'tz:admin', { cutId: 'c_coupled', remediationCost: 2 }),
      ];
      const p1 = findShortestPathEdges('e1', 'tz:admin', edges)!;
      const p2 = findShortestPathEdges('e2', 'tz:admin', edges)!;
      const activePaths = [
        { entryId: 'e1', targetId: 'tz:admin', edgeIds: p1.edgeIds },
        { entryId: 'e2', targetId: 'tz:admin', edgeIds: p2.edgeIds },
      ];
      const costSpecs = computeCutCostSpecs(edges);

      const dom = computeAttackDominators(nodes, edges, activePaths, { costSpecs });

      // c_e1_a and c_serial1 are uncoupled 0-detour bridges for e1 -> tz:admin (exact count = 1)
      expect(dom.exactSingleCutPairCounts['c_e1_a']).toBe(1);
      expect(dom.exactSingleCutPairCounts['c_serial1']).toBe(1);
      // c_e2_b is uncoupled but e2 has bypass e2 -> c -> tz:admin, so exact count = 0!
      expect(dom.exactSingleCutPairCounts['c_e2_b']).toBe(0);
      // c_coupled has 2 parallel edges to tz:admin, neither individually post-dominates e2 -> MUST NOT be marked exact!
      expect(dom.exactSingleCutPairCounts['c_coupled']).toBeUndefined();

      // Dominator pruning keeps cheaper c_serial1 (cost 1) and drops strictly costlier c_e1_a (cost 5)
      const pruned = pruneCandidatesByDominators(
        [{ cid: 'c_e1_a' }, { cid: 'c_serial1' }, { cid: 'c_coupled' }],
        dom,
        costSpecs
      );
      expect(pruned.prunedCutIds).toContain('c_e1_a');
      expect(pruned.kept.map((x) => x.cid)).toContain('c_serial1');
      expect(pruned.kept.map((x) => x.cid)).toContain('c_coupled');
    });
  });

  describe('2. Dominator-Accelerated Minimal-Cut Equivalence & >= 2.0x Fewer MVCC Probes (Real Relate 1.5.0)', () => {
    it('achieves 100.0% minimal-cut equivalence and >= 2.0x MVCC query reduction on chain-heavy cluster', async () => {
      // Build 8-workload cluster with 6-hop serial chains + shared RBAC choke + 1 parallel diamond
      const nodes: GraphNode[] = [
        makeNode('entry:internet', 'EntryPoint', {
          isEntryPoint: true,
          internetExposed: true,
          metadata: { external: true },
        }),
        makeNode('tz:cluster-admin', 'CrownJewel', { tierZero: true }),
        makeNode('tz:cluster-secrets', 'CrownJewel', { tierZero: true }),
      ];
      const edges: GraphEdge[] = [];

      // 6 independent 6-hop serial chains (36 serial cuts!)
      for (let i = 1; i <= 6; i++) {
        const wl = `wl:ns${i}/deployment/app-${i}`;
        const sa = `sa:ns${i}/app-${i}-sa`;
        const r1 = `role:ns${i}/stage1-${i}`;
        const r2 = `role:ns${i}/stage2-${i}`;
        const r3 = `role:ns${i}/stage3-${i}`;
        nodes.push(
          makeNode(wl, 'Workload', { namespace: `ns${i}`, isEntryPoint: true }),
          makeNode(sa, 'Principal', { namespace: `ns${i}` }),
          makeNode(r1, 'Role', { namespace: `ns${i}` }),
          makeNode(r2, 'Role', { namespace: `ns${i}` }),
          makeNode(r3, 'Role', { namespace: `ns${i}` })
        );
        edges.push(
          makeEdge(`e_sa_${i}`, wl, sa, {
            cutId: `cut:automount:${i}`,
            remediationKind: 'disable-automount',
            remediationCost: 4.0,
          }),
          makeEdge(`e_r1_${i}`, sa, r1, {
            cutId: `cut:bind1:${i}`,
            remediationKind: 'remove-binding',
            remediationCost: 3.0,
          }),
          makeEdge(`e_r2_${i}`, r1, r2, {
            cutId: `cut:esc2:${i}`,
            remediationKind: 'narrow-role-rule',
            remediationCost: 2.0,
          }),
          makeEdge(`e_r3_${i}`, r2, r3, {
            cutId: `cut:esc3:${i}`,
            remediationKind: 'narrow-role-rule',
            remediationCost: 1.5,
          }),
          makeEdge(`e_tz_${i}`, r3, i % 2 === 0 ? 'tz:cluster-secrets' : 'tz:cluster-admin', {
            cutId: `cut:tz:${i}`,
            remediationKind: 'apply-network-policy',
            remediationCost: 1.0,
          })
        );
      }

      // Plus 1 internet-exposed diamond feeding a shared hub
      nodes.push(
        makeNode('wl:prod/deployment/gateway', 'Workload', {
          namespace: 'prod',
          isEntryPoint: true,
        }),
        makeNode('sa:prod/gw-a', 'Principal', { namespace: 'prod' }),
        makeNode('sa:prod/gw-b', 'Principal', { namespace: 'prod' }),
        makeNode('role:prod/gw-admin', 'Role', { namespace: 'prod' })
      );
      edges.push(
        makeEdge('e_inet_gw', 'entry:internet', 'wl:prod/deployment/gateway', {
          cutId: 'cut:gw-ingress',
          remediationKind: 'apply-network-policy',
          remediationCost: 1.0,
        }),
        makeEdge('e_gw_a', 'wl:prod/deployment/gateway', 'sa:prod/gw-a', {
          cutId: 'cut:gw-a',
          remediationCost: 2.0,
        }),
        makeEdge('e_gw_b', 'wl:prod/deployment/gateway', 'sa:prod/gw-b', {
          cutId: 'cut:gw-b',
          remediationCost: 2.0,
        }),
        makeEdge('e_a_adm', 'sa:prod/gw-a', 'role:prod/gw-admin', {
          cutId: 'cut:a-adm',
          remediationCost: 2.5,
        }),
        makeEdge('e_b_adm', 'sa:prod/gw-b', 'role:prod/gw-admin', {
          cutId: 'cut:b-adm',
          remediationCost: 2.5,
        }),
        makeEdge('e_adm_tz', 'role:prod/gw-admin', 'tz:cluster-admin', {
          cutId: 'cut:gw-admin-tz',
          remediationKind: 'remove-binding',
          remediationCost: 1.2,
        })
      );

      const graph = makeCompiledGraph('chain-heavy-test', nodes, edges);
      const { nodeCache, edgeCache, cutFromMap } = buildCaches(graph);
      const driver = new NativeRelateDriver(':memory:');
      try {
        await ingestGraphToRelate(driver, graph, { includeFulltext: false });
        const beforeCount = Number(
          (await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS c')).rows[0]?.c ?? 0
        );

        const baseline = await runCostAwareMinimalCut(driver, nodeCache, edgeCache, cutFromMap, null, {
          objective: 'min-cost',
        });
        const withoutDom = await runParallelSafeCelf(driver, nodeCache, edgeCache, cutFromMap, null, {
          objective: 'min-cost',
          useDominatorPruning: false,
          concurrency: 4,
        });
        const withDom = await runParallelSafeCelf(driver, nodeCache, edgeCache, cutFromMap, null, {
          objective: 'min-cost',
          useDominatorPruning: true,
          concurrency: 4,
        });

        const afterCount = Number(
          (await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS c')).rows[0]?.c ?? 0
        );
        expect(afterCount).toBe(beforeCount);

        // 100.0% minimal-cut equivalence across all three solvers!
        const baseSet = baseline.permanentMinimalCut.map((s) => s.cutId).sort();
        const noDomSet = withoutDom.permanentMinimalCut.map((s) => s.cutId).sort();
        const domSet = withDom.permanentMinimalCut.map((s) => s.cutId).sort();

        expect(noDomSet).toEqual(baseSet);
        expect(domSet).toEqual(baseSet);
        expect(withDom.totalCost).toBeCloseTo(baseline.totalCost, 4);
        expect(withDom.totalRiskAfter).toBe(0);

        // >= 2.0x fewer MVCC queries with Dominator pre-filter!
        expect(withDom.stats.dominatorZeroQueryHits).toBeGreaterThan(0);
        expect(withDom.stats.prunedByDominators).toBeGreaterThan(0);
        expect(withDom.stats.conflicts).toBe(0);
        const reductionFactor =
          withoutDom.stats.mvccQueriesExecuted / Math.max(1, withDom.stats.mvccQueriesExecuted);
        expect(reductionFactor).toBeGreaterThanOrEqual(2.0);
      } finally {
        await driver.close();
      }
    });
  });

  describe('3. Security Margin (M*) & 1-Edge Latent Fragility (0-1 Deque BFS + MVCC Proof)', () => {
    it('classifies M* = 0 (live breach), M* = 1 (1-edge brittle A-), M* = 2 (defense-in-depth A), and M* = Infinity (A+)', async () => {
      // Case A: M* = 0 (Live internet breach)
      const liveYaml = `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: admin-sa
  namespace: prod
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admin-sa-binding
subjects:
  - kind: ServiceAccount
    name: admin-sa
    namespace: prod
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-api
  namespace: prod
spec:
  selector:
    matchLabels: { app: web-api }
  template:
    metadata:
      labels: { app: web-api }
    spec:
      serviceAccountName: admin-sa
      containers:
        - name: web
          image: nginx:1.25
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
  namespace: prod
spec:
  type: LoadBalancer
  selector: { app: web-api }
  ports: [{ port: 80 }]
`;
      const liveCompiled = compileClusterGraph('live-m0', [{ filename: 'live.yaml', content: liveYaml }]);
      const liveActivePath: AttackPath = {
        id: 'p1',
        entryId: 'entry:internet',
        entryName: 'internet',
        entryKind: 'Internet',
        entryNamespace: 'external',
        internetExposed: true,
        targetId: 'tz:cluster-admin',
        targetName: 'cluster-admin',
        targetKind: 'ClusterAdmin',
        hops: 4,
        severity: 'CRITICAL',
        isToxicCombination: true,
        nodeIds: ['entry:internet', 'wl:prod/deployment/web-api', 'sa:prod/admin-sa', 'role:cluster/cluster-admin', 'tz:cluster-admin'],
        nodes: [],
        steps: [],
      };
      const m0 = analyzeSecurityMargin(liveCompiled, [liveActivePath]);
      expect(m0.clusterMargin).toBe(0);
      expect(m0.resilienceGrade).toBe('F');

      // Case B: M* = 1 (0 live paths, but single automountServiceAccountToken: false protects cluster-admin!)
      const m1Yaml = liveYaml.replace(
        'serviceAccountName: admin-sa',
        'serviceAccountName: admin-sa\n      automountServiceAccountToken: false'
      );
      const m1Docs = parseManifests([{ filename: 'm1.yaml', content: m1Yaml }]).documents;
      const m1Compiled = compileClusterGraph('hardened-m1', [{ filename: 'm1.yaml', content: m1Yaml }]);
      const m1Guards = extractLatentGuards(m1Compiled, m1Docs);
      expect(m1Guards.some((g) => g.guardKind === 'AUTOMOUNT_FALSE')).toBe(true);

      const m1Report = analyzeSecurityMargin(m1Compiled, [], m1Guards);
      expect(m1Report.clusterMargin).toBe(1);
      expect(m1Report.resilienceGrade).toBe('A-');
      expect(m1Report.latentFragilityCount).toBeGreaterThanOrEqual(1);
      expect(m1Report.fragileGuards[0].guard.guardKind).toBe('AUTOMOUNT_FALSE');
      expect(m1Report.fragileGuards[0].unlockedTargetIds).toContain('tz:cluster-admin');
      expect(m1Report.fragileGuards[0].unlockedEntryIds).toContain('entry:internet');
      expect(m1Report.fragileGuards[0].blastRadiusCount).toBeGreaterThanOrEqual(2);

      // Verify top fragile guard directly inside real Relate 1.5.0 via rollback-only MVCC transaction!
      const driver = new NativeRelateDriver(':memory:');
      try {
        await ingestGraphToRelate(driver, m1Compiled, { includeFulltext: false });
        const edgesBefore = Number(
          (await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS c')).rows[0]?.c ?? 0
        );
        const verifiedReport = await verifyFragileGuardsWithMvcc(driver, m1Report, 3);
        const edgesAfter = Number(
          (await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS c')).rows[0]?.c ?? 0
        );
        expect(verifiedReport.fragileGuards[0].mvccVerified).toBe(true);
        expect(edgesAfter).toBe(edgesBefore);
      } finally {
        await driver.close();
      }

      // Case C: M* = 2 (2-layer defense-in-depth: NETPOL_DEFAULT_DENY + AUTOMOUNT_FALSE!)
      const m2Nodes: GraphNode[] = [
        makeNode('entry:internet', 'EntryPoint', {
          isEntryPoint: true,
          internetExposed: true,
          metadata: { external: true },
        }),
        makeNode('wl:prod/deployment/vault-ui', 'Workload', {
          namespace: 'prod',
          isEntryPoint: false, // external internet-only entrypoint graph
          metadata: { serviceAccount: 'vault-sa', automountToken: false, netpolDefaultDeny: true },
        }),
        makeNode('sa:prod/vault-sa', 'Principal', { namespace: 'prod' }),
        makeNode('role:cluster/cluster-admin', 'Role', { namespace: 'cluster' }),
        makeNode('tz:cluster-admin', 'CrownJewel', { tierZero: true }),
      ];
      const m2Edges: GraphEdge[] = [
        makeEdge('e_sa_role', 'sa:prod/vault-sa', 'role:cluster/cluster-admin'),
        makeEdge('e_role_tz', 'role:cluster/cluster-admin', 'tz:cluster-admin'),
      ];
      const m2Graph = makeCompiledGraph('defense-in-depth-m2', m2Nodes, m2Edges);
      const m2Guards = extractLatentGuards(m2Graph);
      expect(m2Guards.map((g) => g.guardKind).sort()).toEqual([
        'AUTOMOUNT_FALSE',
        'NETPOL_DEFAULT_DENY',
      ]);
      const m2Report = analyzeSecurityMargin(m2Graph, [], m2Guards);
      expect(m2Report.clusterMargin).toBe(2);
      expect(m2Report.resilienceGrade).toBe('A');
      expect(m2Report.marginByWorkload['entry:internet']).toBe(2);
      expect(m2Report.latentFragilityCount).toBe(0);

      // Case D: M* = Infinity (Structurally isolated Grade A+)
      const mInfNodes: GraphNode[] = [
        makeNode('wl:isolated/deployment/static', 'Workload', {
          namespace: 'isolated',
          isEntryPoint: true,
        }),
        makeNode('tz:cluster-admin', 'CrownJewel', { tierZero: true }),
      ];
      const mInfGraph = makeCompiledGraph('isolated-inf', mInfNodes, []);
      const mInfReport = analyzeSecurityMargin(mInfGraph, [], []);
      expect(mInfReport.clusterMargin).toBe(Infinity);
      expect(mInfReport.resilienceGrade).toBe('A+');
      expect(mInfReport.latentFragilityCount).toBe(0);
    });

    it('extracts all 10 canonical LatentGuardKind controls cleanly', () => {
      const nodes: GraphNode[] = [
        makeNode('entry:internet', 'EntryPoint', { isEntryPoint: true, internetExposed: true }),
        makeNode('repo:org/app', 'CodeRepo', { isEntryPoint: true }),
        makeNode('wl:prod/deployment/app', 'Workload', {
          namespace: 'prod',
          isEntryPoint: true,
          metadata: {
            serviceAccount: 'app-sa',
            automountToken: false,
            netpolDefaultDeny: true,
            psaRestricted: true,
            seccompRuntimeDefault: true,
            imdsv2HopLimit1: true,
            imdsTargetId: 'node:worker-1',
          },
        }),
        makeNode('sa:prod/app-sa', 'Principal', { kind: 'ServiceAccount', namespace: 'prod' }),
        makeNode('role:prod/secret-reader', 'Role', {
          namespace: 'prod',
          metadata: { rbacScoped: true },
        }),
        makeNode('cloud:prod-admin', 'CloudRole', {
          namespace: 'aws',
          metadata: { irsaSubPinned: true, wifConditionPinned: true },
        }),
        makeNode('node:worker-1', 'Node', { namespace: 'cluster' }),
        makeNode('tz:cluster-secrets', 'CrownJewel', { tierZero: true }),
        makeNode('tz:node-root', 'CrownJewel', { tierZero: true }),
      ];
      const graph = makeCompiledGraph('all-10-guards', nodes, [], {
        meshPostures: {
          'wl:prod/deployment/app': {
            workloadId: 'wl:prod/deployment/app',
            mtlsMode: 'STRICT',
            istioAuthzEnforced: true,
            istioExternalDenied: true,
            istioWebhook8443Isolated: false,
            istioSidecarBypassed: false,
            istioAuthzPermissiveBypass: false,
            istioExposedVirtualServices: [],
            ciliumIngressDefaultDeny: true,
            ciliumWorldDenied: true,
            ciliumWebhook8443Isolated: false,
            ciliumL7HttpRules: [],
            ciliumImdsEgressBlocked: true,
          },
        },
      });

      const guards: LatentGuardEdge[] = extractLatentGuards(graph);
      const extractedKinds = new Set(guards.map((g) => g.guardKind));
      for (const kind of ALL_LATENT_GUARD_KINDS) {
        expect(extractedKinds.has(kind), `Missing guard kind ${kind}`).toBe(true);
      }
    });
  });

  describe('4. Anytime Risk-Integral Sequencing (Exact Held-Karp DP & Smith Greedy)', () => {
    function makeCutStep(
      step: number,
      cutId: string,
      remediationKind: RemediationKind,
      pathsBroken: number,
      riskEliminated: number,
      effectiveCost = 1.0
    ): CostAwareMinimalCutStep {
      return {
        step,
        cutId,
        title: `Fix ${cutId}`,
        remediationKind,
        patch: `# patch ${cutId}`,
        sourceFile: 'cluster.yaml',
        sourceLine: step * 10,
        pathsBrokenThisStep: pathsBroken,
        pathsRemainingAfter: 0,
        exposurePctAfter: 0,
        effectiveCost,
        riskEliminatedThisStep: riskEliminated,
        riskPerCostRatio: riskEliminated / effectiveCost,
        isVirtualPatch: remediationKind === 'apply-network-policy',
        phase: remediationKind === 'apply-network-policy' ? 'immediate-virtual-patch' : 'permanent-root-fix',
        mitigationConfidence: 'EXACT_GRAPH_CUT',
      };
    }

    it('matches brute-force global optimum over 6! = 720 permutations and saves >= 35% Risk-Exposure Hours vs CVSS & Edge-Greedy', () => {
      // Mix of fast virtual patches (high Smith ratio) and slow CVE upgrades / node rebuilds (high CVSS / slightly higher raw paths!)
      const steps: CostAwareMinimalCutStep[] = [
        makeCutStep(1, 'cut:upgrade-base-image', 'upgrade-base-image', 22, 45),
        makeCutStep(2, 'cut:upgrade-pkg-openssl', 'upgrade-package', 20, 40),
        makeCutStep(3, 'cut:netpol-checkout', 'apply-network-policy', 18, 95),
        makeCutStep(4, 'cut:remove-crb-admin', 'remove-binding', 15, 85),
        makeCutStep(5, 'cut:disable-automount', 'disable-automount', 12, 65),
        makeCutStep(6, 'cut:node-runtime-upgrade', 'upgrade-node-runtime', 25, 30),
      ];
      const totalRisk = steps.reduce((s, x) => s + x.riskEliminatedThisStep, 0);
      const durations = [
        { cutId: 'cut:upgrade-base-image', durationHours: 24 },
        { cutId: 'cut:upgrade-pkg-openssl', durationHours: 16 },
        { cutId: 'cut:netpol-checkout', durationHours: 0.25 },
        { cutId: 'cut:remove-crb-admin', durationHours: 0.5 },
        { cutId: 'cut:disable-automount', durationHours: 0.5 },
        { cutId: 'cut:node-runtime-upgrade', durationHours: 48 },
      ];
      const durMap = new Map(durations.map((d) => [d.cutId, d.durationHours]));

      const res = sequenceAnytimeRiskIntegral(steps, totalRisk, durations);
      expect(res.algorithm).toBe('held-karp-exact');

      // Exhaustive 6! = 720 brute-force permutation oracle
      const indices = [0, 1, 2, 3, 4, 5];
      let bruteBest = Infinity;
      const permute = (arr: number[], l: number) => {
        if (l === arr.length) {
          let rem = totalRisk;
          let integral = 0;
          for (const idx of arr) {
            const s = steps[idx];
            integral += durMap.get(s.cutId)! * rem;
            rem -= s.riskEliminatedThisStep;
          }
          if (integral < bruteBest) bruteBest = integral;
          return;
        }
        for (let i = l; i < arr.length; i++) {
          [arr[l], arr[i]] = [arr[i], arr[l]];
          permute(arr, l + 1);
          [arr[l], arr[i]] = [arr[i], arr[l]];
        }
      };
      permute(indices, 0);

      expect(res.optimalRiskHours).toBeCloseTo(bruteBest, 4);
      expect(res.riskHoursSavedVsCvssPct).toBeGreaterThanOrEqual(35);
      expect(res.riskHoursSavedVsGreedyPct).toBeGreaterThanOrEqual(35);
      expect(res.riskHoursSavedPct).toBeGreaterThanOrEqual(35);
      // Fast high-ratio virtual patch MUST be scheduled first!
      expect(res.orderedSteps[0].cutId).toBe('cut:netpol-checkout');
    });

    it('solves non-additive parallel-bypass diamond globally via Held-Karp DP where single-step greedy stalls', () => {
      // Diamond: c1 (0.5h) + c2 (0.5h) jointly drop 100 risk, 0 alone; c_slow (16h) drops 10 risk alone!
      const steps: CostAwareMinimalCutStep[] = [
        makeCutStep(1, 'c_slow', 'upgrade-package', 2, 10),
        makeCutStep(2, 'c1_branch', 'apply-network-policy', 0, 0),
        makeCutStep(3, 'c2_branch', 'apply-network-policy', 5, 100),
      ];
      const durations = [
        { cutId: 'c_slow', durationHours: 16 },
        { cutId: 'c1_branch', durationHours: 0.5 },
        { cutId: 'c2_branch', durationHours: 0.5 },
      ];
      const evalOracle = (applied: ReadonlySet<string>): number => {
        let risk = 110;
        if (applied.has('c_slow')) risk -= 10;
        if (applied.has('c1_branch') && applied.has('c2_branch')) risk -= 100;
        return risk;
      };

      const res = sequenceAnytimeRiskIntegral(steps, 110, durations, {
        evaluateSubsetRisk: evalOracle,
      });
      expect(res.algorithm).toBe('held-karp-exact');
      // Optimal order runs [c1, c2] first (0.5*110 + 0.5*110 + 16*10 = 270) vs [c_slow, c1, c2] (16*110 + 0.5*100 + 0.5*100 = 1860)!
      expect(res.optimalRiskHours).toBeCloseTo(270, 4);
      expect(res.orderedSteps[2].cutId).toBe('c_slow');
      expect(res.riskHoursSavedVsCvssPct).toBeGreaterThan(80);
    });

    it('scales to > 12 steps via Smith-Greedy + 2-opt with >= 35% Risk-Exposure Hours saved', () => {
      const steps: CostAwareMinimalCutStep[] = [];
      const durations: Array<{ cutId: string; durationHours: number }> = [];
      for (let i = 1; i <= 16; i++) {
        const isSlowCve = i <= 6;
        const kind: RemediationKind = isSlowCve ? 'upgrade-package' : 'apply-network-policy';
        const risk = isSlowCve ? 15 : 40;
        const paths = isSlowCve ? 10 : 8;
        const dur = isSlowCve ? 24 : 0.25;
        steps.push(makeCutStep(i, `cut:step-${i}`, kind, paths, risk));
        durations.push({ cutId: `cut:step-${i}`, durationHours: dur });
      }
      const totalRisk = steps.reduce((s, x) => s + x.riskEliminatedThisStep, 0);
      const res = sequenceAnytimeRiskIntegral(steps, totalRisk, durations);
      expect(res.algorithm).toBe('smith-greedy');
      expect(res.orderedSteps).toHaveLength(16);
      expect(res.riskHoursSavedVsCvssPct).toBeGreaterThanOrEqual(35);
      expect(res.riskHoursSavedVsGreedyPct).toBeGreaterThanOrEqual(35);
      for (let i = 1; i < res.orderedSteps.length; i++) {
        expect(res.orderedSteps[i].riskAfter).toBeLessThanOrEqual(res.orderedSteps[i - 1].riskAfter + 1e-6);
      }
    });
  });

  describe('5. Multi-Core Parallel MVCC Concurrency, Zero Conflicts & WASM Sequential Fallback', () => {
    function buildCoupledMultiCutGraph(): CompiledGraph {
      const nodes: GraphNode[] = [
        makeNode('tz:cluster-admin', 'CrownJewel', { tierZero: true }),
      ];
      const edges: GraphEdge[] = [];

      // 12 coupled multi-edge bypass diamonds (each cutId touches 2 edges => forces parallel MVCC batch dispatch!)
      for (let i = 1; i <= 12; i++) {
        const wl = `wl:team${i}/deployment/svc-${i}`;
        const sa1 = `sa:team${i}/sa-a`;
        const sa2 = `sa:team${i}/sa-b`;
        const r = `role:team${i}/r-admin`;
        nodes.push(
          makeNode(wl, 'Workload', { namespace: `team${i}`, isEntryPoint: true }),
          makeNode(sa1, 'Principal', { namespace: `team${i}` }),
          makeNode(sa2, 'Principal', { namespace: `team${i}` }),
          makeNode(r, 'Role', { namespace: `team${i}` })
        );
        // Coupled 2-edge cut across both branches (cannot be certified single-edge!)
        edges.push(
          makeEdge(`e_a_${i}`, wl, sa1, {
            cutId: `cut:coupled-sa-${i}`,
            remediationKind: 'disable-automount',
            remediationCost: 1.0 + (i % 3) * 0.25,
          }),
          makeEdge(`e_b_${i}`, wl, sa2, {
            cutId: `cut:coupled-sa-${i}`,
            remediationKind: 'disable-automount',
            remediationCost: 1.0 + (i % 3) * 0.25,
          }),
          makeEdge(`e_a_r_${i}`, sa1, r, {
            cutId: `cut:bind-a-${i}`,
            remediationKind: 'remove-binding',
            remediationCost: 3.0,
          }),
          makeEdge(`e_b_r_${i}`, sa2, r, {
            cutId: `cut:bind-b-${i}`,
            remediationKind: 'remove-binding',
            remediationCost: 3.0,
          }),
          makeEdge(`e_r_tz_${i}`, r, 'tz:cluster-admin', {
            cutId: `cut:role-tz-${i}`,
            remediationKind: 'upgrade-package',
            remediationCost: 4.0,
          })
        );
      }

      return makeCompiledGraph('coupled-parallel-mvcc', nodes, edges);
    }

    it('dispatches concurrent MVCC batches on real @relate/relate@1.5.0 with 0 conflicts, exact parity & anytime sequencing', async () => {
      const graph = buildCoupledMultiCutGraph();
      const { nodeCache, edgeCache, cutFromMap } = buildCaches(graph);
      const driver = new NativeRelateDriver(':memory:');

      try {
        await ingestGraphToRelate(driver, graph, { includeFulltext: false });
        const beforeEdges = Number(
          (await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS c')).rows[0]?.c ?? 0
        );

        const baseline = await runCostAwareMinimalCut(driver, nodeCache, edgeCache, cutFromMap, null, {
          objective: 'min-cost',
        });
        const parallel = await runParallelSafeCelf(driver, nodeCache, edgeCache, cutFromMap, null, {
          objective: 'min-cost',
          concurrency: 4,
          useDominatorPruning: true,
          sequenceObjective: 'anytime-risk-integral',
        });

        // Graceful single-connection WASM-like fallback wrapper (strips parallel & speculative hooks)
        const wasmLikeDriver: RelateDriver = {
          query: (cypher, params) => driver.query(cypher, params),
          executeBatch: (stmts) => driver.executeBatch(stmts),
          withSimulatedCuts: (cuts, fn, hints) => driver.withSimulatedCuts(cuts, fn, hints),
          close: async () => {},
        };
        const wasmFallback = await runParallelSafeCelf(
          wasmLikeDriver,
          nodeCache,
          edgeCache,
          cutFromMap,
          null,
          {
            objective: 'min-cost',
            concurrency: 4,
            useDominatorPruning: true,
          }
        );

        const afterEdges = Number(
          (await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS c')).rows[0]?.c ?? 0
        );
        expect(afterEdges).toBe(beforeEdges);

        // Parallel MVCC pool genuinely executed multi-worker batches with 0 conflicts!
        expect(parallel.stats.usedParallelDriver).toBe(true);
        expect(parallel.stats.parallelBatches).toBeGreaterThanOrEqual(1);
        expect(parallel.stats.workersUsed).toBeGreaterThanOrEqual(2);
        expect(parallel.stats.conflicts).toBe(0);

        // WASM-like driver fell back gracefully to sequential mode with 0 conflicts!
        expect(wasmFallback.stats.usedParallelDriver).toBe(false);
        expect(wasmFallback.stats.conflicts).toBe(0);

        // 100.0% identical minimal-cut set & cost across baseline, parallel, and WASM fallback!
        const baseCuts = baseline.permanentMinimalCut.map((s) => s.cutId).sort();
        const parCuts = parallel.permanentMinimalCut.map((s) => s.cutId).sort();
        const wasmCuts = wasmFallback.permanentMinimalCut.map((s) => s.cutId).sort();
        expect(parCuts).toEqual(baseCuts);
        expect(wasmCuts).toEqual(baseCuts);
        expect(parallel.totalCost).toBeCloseTo(baseline.totalCost, 4);
        expect(parallel.anytimeComparison).toBeDefined();
        expect(parallel.anytimeComparison!.orderedSteps.length).toBe(parallel.steps.length);

        // Also exercise the withSpeculativeTransaction-only parallel fallback path (no withParallelSimulatedCuts)
        const specTxOnlyDriver: RelateDriver = {
          query: (cypher, params) => driver.query(cypher, params),
          executeBatch: (stmts) => driver.executeBatch(stmts),
          withSimulatedCuts: (cuts, fn, hints) => driver.withSimulatedCuts(cuts, fn, hints),
          withSpeculativeTransaction: (fn, opts) => driver.withSpeculativeTransaction(fn, opts),
          close: async () => {},
        };
        const specTxParallel = await runParallelSafeCelf(
          specTxOnlyDriver,
          nodeCache,
          edgeCache,
          cutFromMap,
          null,
          {
            objective: 'min-cost',
            concurrency: 4,
            useDominatorPruning: true,
          }
        );
        expect(specTxParallel.stats.usedParallelDriver).toBe(true);
        expect(specTxParallel.stats.conflicts).toBe(0);
        expect(specTxParallel.permanentMinimalCut.map((s) => s.cutId).sort()).toEqual(baseCuts);
      } finally {
        await driver.close();
      }
    });

    it('matches real Relate 1.5.0 MVCC single-cut oracle 100.0% on examples/acme-prod-eks.yaml', async () => {
      const yamlPath = path.resolve(__dirname, '../../../examples/acme-prod-eks.yaml');
      const yamlText = fs.readFileSync(yamlPath, 'utf8');
      const compiled = compileClusterGraph('acme-prod-eks', [
        { filename: 'acme-prod-eks.yaml', content: yamlText },
      ]);
      const { nodeCache, edgeCache, cutFromMap } = buildCaches(compiled);
      const driver = new NativeRelateDriver(':memory:');

      try {
        await ingestGraphToRelate(driver, compiled, { includeFulltext: false });
        const basePathsRes = await driver.query(CYPHER_QUERIES.shortestPathsToTierZero);
        const activePaths = basePathsRes.rows.map((r) => ({
          entryId: String(r.entryId),
          targetId: String(r.targetId),
          edgeIds: Array.isArray(r.edgeIds) ? r.edgeIds.map(String) : [],
        }));
        const basePairCount = activePaths.length;
        expect(basePairCount).toBeGreaterThan(0);

        const costSpecs = computeCutCostSpecs(compiled.edges);
        const dom = computeAttackDominators(compiled.nodes, compiled.edges, activePaths, {
          costSpecs,
        });

        // Verify EVERY certified cut in exactSingleCutPairCounts matches Relate 1.5.0 MVCC 100.0%!
        const certifiedCuts = Object.entries(dom.exactSingleCutPairCounts);
        expect(certifiedCuts.length).toBeGreaterThan(0);
        for (const [cutId, predictedBroken] of certifiedCuts) {
          const afterRes = await driver.withSimulatedCuts(
            [cutId],
            (q) => q(CYPHER_QUERIES.shortestPathsToTierZero),
            { fromIds: cutFromMap.get(cutId) }
          );
          const actualBroken = basePairCount - afterRes.rows.length;
          expect(predictedBroken, `acme-prod-eks single-cut mismatch on ${cutId}`).toBe(actualBroken);
        }

        // Verify 100.0% minimal-cut equivalence & MVCC savings on real acme-prod-eks!
        const baseline = await runCostAwareMinimalCut(driver, nodeCache, edgeCache, cutFromMap, null, {
          objective: 'min-cost',
        });
        const accelerated = await runParallelSafeCelf(driver, nodeCache, edgeCache, cutFromMap, null, {
          objective: 'min-cost',
          concurrency: 4,
          useDominatorPruning: true,
        });
        const unaccelerated = await runParallelSafeCelf(driver, nodeCache, edgeCache, cutFromMap, null, {
          objective: 'min-cost',
          concurrency: 4,
          useDominatorPruning: false,
        });

        expect(accelerated.permanentMinimalCut.map((s) => s.cutId).sort()).toEqual(
          baseline.permanentMinimalCut.map((s) => s.cutId).sort()
        );
        expect(accelerated.totalCost).toBeCloseTo(baseline.totalCost, 4);
        expect(accelerated.stats.mvccQueriesExecuted).toBeLessThan(
          unaccelerated.stats.mvccQueriesExecuted
        );
      } finally {
        await driver.close();
      }
    });

    it('infers 0-gain parallel prerequisite coupling in Anytime Mode C and scales Lengauer-Tarjan + 0-1 BFS to 5,000 nodes in <100ms', () => {
      // Mode C (no custom oracle): 0-gain setup cut followed by 100-risk breaker must stay coupled in order
      const modeCSteps: CostAwareMinimalCutStep[] = [
        {
          step: 1,
          cutId: 'c_setup',
          title: 'Break branch 1',
          remediationKind: 'apply-network-policy',
          patch: '',
          sourceFile: 'a.yaml',
          sourceLine: 1,
          pathsBrokenThisStep: 0,
          pathsRemainingAfter: 6,
          exposurePctAfter: 100,
          effectiveCost: 1,
          riskEliminatedThisStep: 0,
          riskPerCostRatio: 0,
          isVirtualPatch: true,
          phase: 'immediate-virtual-patch',
          mitigationConfidence: 'EXACT_GRAPH_CUT',
        },
        {
          step: 2,
          cutId: 'c_breaker',
          title: 'Break branch 2',
          remediationKind: 'apply-network-policy',
          patch: '',
          sourceFile: 'a.yaml',
          sourceLine: 2,
          pathsBrokenThisStep: 5,
          pathsRemainingAfter: 1,
          exposurePctAfter: 20,
          effectiveCost: 1,
          riskEliminatedThisStep: 100,
          riskPerCostRatio: 100,
          isVirtualPatch: true,
          phase: 'immediate-virtual-patch',
          mitigationConfidence: 'EXACT_GRAPH_CUT',
        },
        {
          step: 3,
          cutId: 'c_slow_cve',
          title: 'Slow CVE upgrade',
          remediationKind: 'upgrade-package',
          patch: '',
          sourceFile: 'a.yaml',
          sourceLine: 3,
          pathsBrokenThisStep: 1,
          pathsRemainingAfter: 0,
          exposurePctAfter: 0,
          effectiveCost: 3,
          riskEliminatedThisStep: 10,
          riskPerCostRatio: 3.33,
          isVirtualPatch: false,
          phase: 'permanent-root-fix',
          mitigationConfidence: 'EXACT_GRAPH_CUT',
        },
      ];
      const seq = sequenceAnytimeRiskIntegral(modeCSteps, 110, [
        { cutId: 'c_setup', durationHours: 0.5 },
        { cutId: 'c_breaker', durationHours: 0.5 },
        { cutId: 'c_slow_cve', durationHours: 24 },
      ]);
      const orderIds = seq.orderedSteps.map((s) => s.cutId);
      expect(orderIds.indexOf('c_setup')).toBeLessThan(orderIds.indexOf('c_breaker'));
      expect(orderIds[2]).toBe('c_slow_cve');
      expect(seq.riskHoursSavedVsCvssPct).toBeGreaterThan(80);

      // 5,000-node deep chain + cross-edges scale check (verifies zero recursion overflow & sub-100ms latency)
      const N = 5000;
      const scaleNodes: GraphNode[] = [];
      const scaleEdges: GraphEdge[] = [];
      for (let i = 0; i < N; i++) {
        scaleNodes.push(
          makeNode(`n:${i}`, i === N - 1 ? 'CrownJewel' : 'Workload', {
            isEntryPoint: i === 0,
            tierZero: i === N - 1,
          })
        );
        if (i < N - 1) {
          scaleEdges.push(makeEdge(`se:${i}`, `n:${i}`, `n:${i + 1}`, { cutId: `sc:${i}` }));
        }
      }
      // Leave guard gap at last hop so 0-1 BFS computes M* = 1 across 5,000 nodes
      const lastEdge = scaleEdges.pop()!;
      const scaleGraph = makeCompiledGraph('scale-5k', scaleNodes, scaleEdges);
      const tDom0 = performance.now();
      const domTree = computeDominatorTree(
        'n:0',
        scaleNodes.map((n) => n.id),
        scaleEdges
      );
      const domElapsed = performance.now() - tDom0;
      expect(domTree.immediateDominator[`n:${N - 2}`]).toBe(`n:${N - 3}`);
      expect(domTree.dominates('n:0', `n:${N - 2}`)).toBe(true);
      expect(domTree.dominates(`n:${N - 2}`, 'n:0')).toBe(false);
      expect(domElapsed).toBeLessThan(100);

      const fullDom5k = computeAttackDominators(scaleNodes, [...scaleEdges, lastEdge], [
        { entryId: 'n:0', targetId: `n:${N - 1}`, edgeIds: [...scaleEdges, lastEdge].map((e) => e.id) },
      ]);
      expect(fullDom5k.exactSingleCutPairCounts['sc:0']).toBe(1);
      expect(fullDom5k.elapsedMs).toBeLessThan(300);

      const margin5k = analyzeSecurityMargin(scaleGraph, [], [
        {
          id: 'g:last',
          from: lastEdge.from,
          to: lastEdge.to,
          guardKind: 'RBAC_SCOPED',
          resourceRef: 'ClusterRole/final',
          description: 'Final guard',
        },
      ]);
      expect(margin5k.clusterMargin).toBe(1);
      expect(margin5k.elapsedMs).toBeLessThan(100);
    });
  });

  describe('6. Browser-WASM Purity Static Import Guard (0 node:* imports)', () => {
    it('contains zero node:* imports across all 4 Track 1 production core modules', () => {
      const files = [
        path.join(__dirname, 'engine', 'dominators.ts'),
        path.join(__dirname, 'engine', 'securityMargin.ts'),
        path.join(__dirname, 'engine', 'anytimeSequencer.ts'),
        path.join(__dirname, 'engine', 'parallelSafeCelf.ts'),
      ];
      const forbiddenPattern = /(?:from\s+['"]node:|require\(\s*['"]node:|import\s*\(\s*['"]node:)/;

      for (const file of files) {
        expect(fs.existsSync(file), `Missing expected module ${file}`).toBe(true);
        const src = fs.readFileSync(file, 'utf8');
        expect(forbiddenPattern.test(src), `Forbidden node:* import detected in ${file}`).toBe(false);
      }
    });
  });
});
