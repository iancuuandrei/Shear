import type { CutCostSpec, GraphEdge } from '../model/types.js';
import { isEdgeRemovedByCuts } from './unboundedReachability.js';

export const DINIC_INF = 1_000_000_000;
export const DINIC_COST_SCALE = 10;

export interface WeightedCapacityArc {
  /** Legacy 10x scaled capacity (kept for backwards compatibility with legacy graph builders). */
  capacity: number;
  /** Exact unscaled finite capacity in original cost units, or `Infinity` for permanent arcs. */
  exactCapacity?: number;
  /** Explicit permanent/unremediable arc flag separating connectivity from finite weight magnitude. */
  permanent?: boolean;
  cutIds: Set<string>;
}

export type WeightedCapacityGraph = Map<string, Map<string, WeightedCapacityArc>>;

export interface DinicMinCutResult {
  /** Minimum cut cost in original (unscaled) cost units, or Infinity if unremediable. */
  maxFlow: number;
  /** Raw integer-scaled flow (10x cost units for finite cuts, or DINIC_INF if unremediable). */
  rawScaledFlow: number;
  /** True when a permanent-only (non-remediable / infinite-cost) path connects s -> t. */
  unremediable: boolean;
  /** Finite-cost cutIds on the exact minimum s-t cut boundary (S-side -> T-side). */
  saturatedCutIds: Set<string>;
  /** Nodes reachable from sourceId in the residual graph after max-flow termination. */
  reachableFromSource: Set<string>;
}

function isArcPermanent(arc: WeightedCapacityArc): boolean {
  if (arc.permanent !== undefined) {
    return arc.permanent || !Number.isFinite(arc.exactCapacity ?? arc.capacity);
  }
  return !Number.isFinite(arc.capacity) || arc.capacity >= DINIC_INF;
}

function getArcFiniteCost(arc: WeightedCapacityArc): number {
  if (arc.exactCapacity !== undefined) {
    return arc.exactCapacity;
  }
  return arc.capacity / DINIC_COST_SCALE;
}

function scaleFiniteToBigInt(value: number, scale: number): bigint {
  if (value <= 0 || !Number.isFinite(value)) return 0n;
  const prod = value * scale;
  if (prod <= Number.MAX_SAFE_INTEGER) {
    const rounded = Math.round(prod);
    return BigInt(rounded > 0 ? rounded : 1);
  }
  return BigInt(Math.trunc(prod));
}

/**
 * Builds the weighted capacity graph for active edges.
 * - Permanent edges (`remediable === false`) are NEVER dropped even if `appliedCuts.has(e.cutId)`.
 * - Parallel edges between the same (u, v) sharing a cutId are charged once.
 * - Any non-remediable edge or edge whose cutId has infinite cost marks `arc.permanent = true`.
 * - Finite edges preserve exact unscaled capacities in `arc.exactCapacity` for adaptive BigInt Dinic.
 */
export function buildWeightedCapacityGraph(
  edges: Iterable<GraphEdge>,
  appliedCuts: Set<string>,
  costSpecs: Map<string, CutCostSpec>
): WeightedCapacityGraph {
  const adj: WeightedCapacityGraph = new Map();

  for (const e of edges) {
    if (isEdgeRemovedByCuts(e, appliedCuts)) continue;
    if (e.from === e.to) continue;

    let out = adj.get(e.from);
    if (!out) {
      out = new Map();
      adj.set(e.from, out);
    }

    let arc = out.get(e.to);
    if (!arc) {
      arc = { capacity: 0, exactCapacity: 0, permanent: false, cutIds: new Set<string>() };
      out.set(e.to, arc);
    }

    if (arc.permanent) continue;

    const spec = costSpecs.get(e.cutId);
    const effCost = spec ? spec.effectiveCost : Number.POSITIVE_INFINITY;
    if (e.remediable === false || !Number.isFinite(effCost) || effCost <= 0) {
      arc.permanent = true;
      arc.exactCapacity = Number.POSITIVE_INFINITY;
      arc.capacity = DINIC_INF;
      arc.cutIds.clear();
      continue;
    }

    if (!arc.cutIds.has(e.cutId)) {
      arc.cutIds.add(e.cutId);
      arc.exactCapacity = (arc.exactCapacity ?? 0) + effCost;
      const legacyScaled = Math.max(1, Math.round(effCost * DINIC_COST_SCALE));
      arc.capacity = Math.min(DINIC_INF - 1, arc.capacity + legacyScaled);
    }
  }

  return adj;
}

interface ResidualEdge {
  to: number;
  rev: number;
  cap: bigint;
}

/**
 * Exact Adaptive-Scale BigInt Dinic Max-Flow / Min-Cut Solver with Separate Permanent-Edge
 * Connectivity Check.
 *
 * 1. First checks unweighted permanent-edge-only reachability from `sourceId -> targetId`.
 *    Only true permanent-only connectivity marks `unremediable = true, maxFlow = Infinity`.
 * 2. Dynamically scales all finite edge weights to exact BigInt capacities (up to `1e12` scale),
 *    so arbitrarily large finite weights (e.g. `4 × 60_000_000`) NEVER overflow into `Infinity`
 *    and tiny fractional weights (e.g. `4 × 0.04`) preserve exact precision (`0.08`).
 */
export function computeWeightedDinicMinCut(
  adj: WeightedCapacityGraph,
  sourceId: string,
  targetId: string,
  maxHops = Number.POSITIVE_INFINITY
): DinicMinCutResult {
  if (sourceId === targetId) {
    return {
      maxFlow: Number.POSITIVE_INFINITY,
      rawScaledFlow: DINIC_INF,
      unremediable: true,
      saturatedCutIds: new Set(),
      reachableFromSource: new Set([sourceId]),
    };
  }

  // 1. Forward BFS (bounded by maxHops if finite) to prune unreachable nodes
  const dist = new Map<string, number>([[sourceId, 0]]);
  const bfsQueue: string[] = [sourceId];
  for (let qi = 0; qi < bfsQueue.length; qi++) {
    const u = bfsQueue[qi];
    const d = dist.get(u)!;
    if (d >= maxHops) continue;
    const nbrs = adj.get(u);
    if (!nbrs) continue;
    for (const [v, arc] of nbrs.entries()) {
      if (!isArcPermanent(arc) && getArcFiniteCost(arc) <= 0) continue;
      if (!dist.has(v)) {
        dist.set(v, d + 1);
        bfsQueue.push(v);
      }
    }
  }

  if (!dist.has(targetId)) {
    return {
      maxFlow: 0,
      rawScaledFlow: 0,
      unremediable: false,
      saturatedCutIds: new Set(),
      reachableFromSource: new Set(dist.keys()),
    };
  }

  // 2. Intersect with reverse-reachable from targetId
  const revNbrs = new Map<string, string[]>();
  for (const u of dist.keys()) {
    const nbrs = adj.get(u);
    if (!nbrs) continue;
    for (const [v, arc] of nbrs.entries()) {
      if (!dist.has(v)) continue;
      if (!isArcPermanent(arc) && getArcFiniteCost(arc) <= 0) continue;
      let list = revNbrs.get(v);
      if (!list) {
        list = [];
        revNbrs.set(v, list);
      }
      list.push(u);
    }
  }

  const activeNodes = new Set<string>([targetId]);
  const revQueue: string[] = [targetId];
  for (let qi = 0; qi < revQueue.length; qi++) {
    const v = revQueue[qi];
    const parents = revNbrs.get(v);
    if (!parents) continue;
    for (const u of parents) {
      if (!activeNodes.has(u)) {
        activeNodes.add(u);
        revQueue.push(u);
      }
    }
  }

  if (!activeNodes.has(sourceId)) {
    return {
      maxFlow: 0,
      rawScaledFlow: 0,
      unremediable: false,
      saturatedCutIds: new Set(),
      reachableFromSource: new Set([sourceId]),
    };
  }

  // 3. Separate permanent-edge connectivity check (unweighted BFS over permanent-only arcs!)
  const permDist = new Map<string, number>([[sourceId, 0]]);
  const permQueue: string[] = [sourceId];
  for (let qi = 0; qi < permQueue.length; qi++) {
    const u = permQueue[qi];
    const d = permDist.get(u)!;
    if (d >= maxHops) continue;
    const nbrs = adj.get(u);
    if (!nbrs) continue;
    for (const [v, arc] of nbrs.entries()) {
      if (!activeNodes.has(v) || permDist.has(v)) continue;
      if (!isArcPermanent(arc)) continue;
      permDist.set(v, d + 1);
      if (v === targetId) {
        return {
          maxFlow: Number.POSITIVE_INFINITY,
          rawScaledFlow: DINIC_INF,
          unremediable: true,
          saturatedCutIds: new Set(),
          reachableFromSource: new Set(permDist.keys()),
        };
      }
      permQueue.push(v);
    }
  }

  // 4. Determine adaptive exact power-of-10 BigInt scale across all finite active arcs
  const idList = [...activeNodes];
  const idToIdx = new Map<string, number>();
  for (let i = 0; i < idList.length; i++) {
    idToIdx.set(idList[i], i);
  }
  const n = idList.length;
  const sIdx = idToIdx.get(sourceId)!;
  const tIdx = idToIdx.get(targetId)!;

  let maxFinite = 0;
  let hasAnyFinite = false;
  for (const uId of idList) {
    const nbrs = adj.get(uId);
    if (!nbrs) continue;
    for (const [vId, arc] of nbrs.entries()) {
      if (!idToIdx.has(vId) || isArcPermanent(arc)) continue;
      const cost = getArcFiniteCost(arc);
      if (cost > 0 && Number.isFinite(cost)) {
        hasAnyFinite = true;
        if (cost > maxFinite) maxFinite = cost;
      }
    }
  }

  if (!hasAnyFinite) {
    return {
      maxFlow: 0,
      rawScaledFlow: 0,
      unremediable: false,
      saturatedCutIds: new Set(),
      reachableFromSource: new Set([sourceId]),
    };
  }

  // Adaptive scale up to 1e12 keeping `maxFinite * scale <= 1e15` so Math.round stays exact
  const scaleExp = Math.max(
    0,
    Math.min(12, Math.floor(15 - Math.log10(Math.max(1, maxFinite))))
  );
  const scale = Math.pow(10, scaleExp);

  // Sum all scaled finite capacities so BIG_INF strictly exceeds any finite cut!
  let totalFiniteScaled = 0n;
  for (const uId of idList) {
    const nbrs = adj.get(uId);
    if (!nbrs) continue;
    for (const [vId, arc] of nbrs.entries()) {
      if (!idToIdx.has(vId) || isArcPermanent(arc)) continue;
      const cost = getArcFiniteCost(arc);
      if (cost > 0 && Number.isFinite(cost)) {
        totalFiniteScaled += scaleFiniteToBigInt(cost, scale);
      }
    }
  }

  const bigInf = totalFiniteScaled + 1_000_000n;

  // 5. Build exact BigInt Dinic residual graph
  const graph: ResidualEdge[][] = Array.from({ length: n }, () => []);
  const addResidual = (u: number, v: number, cap: bigint) => {
    const fwd: ResidualEdge = { to: v, rev: graph[v].length, cap };
    const bwd: ResidualEdge = { to: u, rev: graph[u].length, cap: 0n };
    graph[u].push(fwd);
    graph[v].push(bwd);
  };

  for (const uId of idList) {
    const u = idToIdx.get(uId)!;
    const nbrs = adj.get(uId);
    if (!nbrs) continue;
    for (const [vId, arc] of nbrs.entries()) {
      const v = idToIdx.get(vId);
      if (v === undefined) continue;
      if (isArcPermanent(arc)) {
        addResidual(u, v, bigInf);
      } else {
        const cost = getArcFiniteCost(arc);
        if (cost <= 0 || !Number.isFinite(cost)) continue;
        addResidual(u, v, scaleFiniteToBigInt(cost, scale));
      }
    }
  }

  // 6. Dinic level-graph BFS + current-arc DFS in exact BigInt arithmetic
  const level = new Int32Array(n);
  const ptr = new Int32Array(n);
  const q = new Int32Array(n);

  const buildLevelGraph = (): boolean => {
    level.fill(-1);
    level[sIdx] = 0;
    let head = 0;
    let tail = 0;
    q[tail++] = sIdx;
    while (head < tail) {
      const u = q[head++];
      const edges = graph[u];
      for (let i = 0; i < edges.length; i++) {
        const e = edges[i];
        if (e.cap > 0n && level[e.to] === -1) {
          level[e.to] = level[u] + 1;
          if (e.to === tIdx) return true;
          q[tail++] = e.to;
        }
      }
    }
    return level[tIdx] !== -1;
  };

  const dfs = (u: number, pushed: bigint): bigint => {
    if (pushed === 0n || u === tIdx) return pushed;
    const edges = graph[u];
    for (; ptr[u] < edges.length; ptr[u]++) {
      const e = edges[ptr[u]];
      if (e.cap <= 0n || level[e.to] !== level[u] + 1) continue;
      const tr = dfs(e.to, pushed < e.cap ? pushed : e.cap);
      if (tr === 0n) continue;
      e.cap -= tr;
      graph[e.to][e.rev].cap += tr;
      return tr;
    }
    return 0n;
  };

  let flowBig = 0n;
  while (buildLevelGraph()) {
    ptr.fill(0);
    while (true) {
      const pushed = dfs(sIdx, bigInf);
      if (pushed === 0n) break;
      flowBig += pushed;
    }
  }

  // 7. Residual-graph BFS from sourceId to identify S-side reachable nodes & saturated min-cut labels
  const vis = new Uint8Array(n);
  vis[sIdx] = 1;
  let head = 0;
  let tail = 0;
  q[tail++] = sIdx;
  while (head < tail) {
    const u = q[head++];
    const edges = graph[u];
    for (let i = 0; i < edges.length; i++) {
      const e = edges[i];
      if (e.cap > 0n && !vis[e.to]) {
        vis[e.to] = 1;
        q[tail++] = e.to;
      }
    }
  }

  const reachableFromSource = new Set<string>();
  for (let i = 0; i < n; i++) {
    if (vis[i]) reachableFromSource.add(idList[i]);
  }

  const saturatedCutIds = new Set<string>();
  for (const uId of reachableFromSource) {
    const nbrs = adj.get(uId);
    if (!nbrs) continue;
    for (const [vId, arc] of nbrs.entries()) {
      if (!activeNodes.has(vId) || reachableFromSource.has(vId)) continue;
      if (isArcPermanent(arc)) continue;
      for (const cid of arc.cutIds) {
        saturatedCutIds.add(cid);
      }
    }
  }

  const rawMaxFlow = Number(flowBig) / scale;
  const maxFlow = Number.isInteger(rawMaxFlow)
    ? rawMaxFlow
    : Number(rawMaxFlow.toPrecision(12));

  return {
    maxFlow,
    rawScaledFlow: Math.round(maxFlow * DINIC_COST_SCALE),
    unremediable: false,
    saturatedCutIds,
    reachableFromSource,
  };
}

/**
 * Convenience multi-source / multi-sink Dinic wrapper using virtual super-source / super-sink
 * nodes connected with permanent arcs to compute exact global min-cut on uncoupled components.
 */
export function computeMultiTerminalWeightedDinicMinCut(
  adj: WeightedCapacityGraph,
  sourceIds: string[],
  targetIds: string[],
  maxHops = Number.POSITIVE_INFINITY
): DinicMinCutResult {
  const SUPER_SRC = '__dinic_super_source__';
  const SUPER_SINK = '__dinic_super_sink__';

  const aug: WeightedCapacityGraph = new Map();
  for (const [u, nbrs] of adj.entries()) {
    aug.set(u, new Map(nbrs));
  }

  const srcMap = new Map<string, WeightedCapacityArc>();
  for (const s of sourceIds) {
    srcMap.set(s, {
      capacity: DINIC_INF,
      exactCapacity: Number.POSITIVE_INFINITY,
      permanent: true,
      cutIds: new Set(),
    });
  }
  aug.set(SUPER_SRC, srcMap);

  for (const t of targetIds) {
    let tNbrs = aug.get(t);
    if (!tNbrs) {
      tNbrs = new Map();
      aug.set(t, tNbrs);
    }
    tNbrs.set(SUPER_SINK, {
      capacity: DINIC_INF,
      exactCapacity: Number.POSITIVE_INFINITY,
      permanent: true,
      cutIds: new Set(),
    });
  }

  return computeWeightedDinicMinCut(aug, SUPER_SRC, SUPER_SINK, maxHops);
}
