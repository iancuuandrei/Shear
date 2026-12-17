import type {
  AttackPath,
  CutCostSpec,
  DominatorAnalysis,
  DominatorBridge,
  GraphEdge,
  GraphNode,
  Severity,
} from '../model/types.js';

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

/**
 * Minimal path shape accepted by dominator analysis (compatible with AttackPath,
 * CostLivePathRec, or lightweight pair witness records).
 */
export interface DominatorPathLike {
  entryId: string;
  targetId: string;
  edgeIds?: string[];
  steps?: Array<{ edgeId: string; cutId?: string }>;
}

export interface DominatorOptions {
  /** Cut IDs already removed from the graph (excluded from live topology). */
  excludedCutIds?: Set<string>;
  /** Optional cost specs for cost-aware equivalence-class pruning. */
  costSpecs?: Map<string, CutCostSpec>;
  /** Optional unweighted mode (treats all finite-cost cuts as cost 1). */
  unweighted?: boolean;
  /** Optional custom list of entry IDs when activePaths is empty. */
  entryIds?: string[];
  /** Optional custom list of target IDs when activePaths is empty. */
  targetIds?: string[];
}

export interface TarjanBridgeResult {
  bridgeEdgeIds: Set<string>;
  bridgeCutIds: Set<string>;
  articulationNodeIds: Set<string>;
}

export interface PruneCandidatesResult<T extends { cutId?: string; cid?: string }> {
  kept: T[];
  prunedCutIds: string[];
  dominatorMap: Record<string, string>;
}

/**
 * Flat CSR + Euler-tour Lengauer-Tarjan dominator tree result.
 * Zero recursion (safe on 100k+ vertex graphs), O(E * alpha(V, E)) time.
 */
interface LengauerTarjanResult {
  /** Number of vertices visited from root (1..nVisited). */
  nVisited: number;
  /** 1-based DFS discovery number (0 = unreachable from root). */
  dfnum: Int32Array;
  /** Immediate dominator index (-1 for root or unreachable). */
  idom: Int32Array;
  /** Euler tour entry timestamp on the dominator tree (-1 if unreachable). */
  tin: Int32Array;
  /** Euler tour exit timestamp on the dominator tree (-1 if unreachable). */
  tout: Int32Array;
}

function asArray<T>(input: Iterable<T> | Map<string, T>): T[] {
  if (input instanceof Map) return [...input.values()];
  return Array.isArray(input) ? input : [...input];
}

/**
 * Exact iterative Lengauer-Tarjan dominator tree computation on a flat CSR graph.
 *
 * Graph is represented as CSR arrays (`outHead`, `outTo`) over vertices `0..numVertices-1`.
 * Computes exact immediate dominators `idom` and O(1) ancestor Euler tour (`tin`, `tout`).
 */
function runLengauerTarjanCsr(
  numVertices: number,
  root: number,
  outHead: Int32Array,
  outTo: Int32Array
): LengauerTarjanResult {
  const dfnum = new Int32Array(numVertices);
  const parent = new Int32Array(numVertices);
  parent.fill(-1);
  const vertex = new Int32Array(numVertices + 1);

  // 1. Iterative DFS from root to assign 1-based dfnum and DFS tree parent
  const dfsNodeStack = new Int32Array(numVertices);
  const dfsEdgePtr = new Int32Array(numVertices);
  let sp = 0;
  let nVisited = 0;

  if (root >= 0 && root < numVertices) {
    nVisited = 1;
    dfnum[root] = 1;
    vertex[1] = root;
    dfsNodeStack[0] = root;
    dfsEdgePtr[0] = outHead[root];
    sp = 1;

    while (sp > 0) {
      const top = sp - 1;
      const u = dfsNodeStack[top];
      const end = outHead[u + 1];
      let ptr = dfsEdgePtr[top];

      let pushed = false;
      while (ptr < end) {
        const v = outTo[ptr++];
        if (dfnum[v] === 0) {
          dfsEdgePtr[top] = ptr;
          nVisited++;
          dfnum[v] = nVisited;
          vertex[nVisited] = v;
          parent[v] = u;
          dfsNodeStack[sp] = v;
          dfsEdgePtr[sp] = outHead[v];
          sp++;
          pushed = true;
          break;
        }
      }
      if (!pushed) {
        sp--;
      }
    }
  }

  const idom = new Int32Array(numVertices);
  idom.fill(-1);
  const tin = new Int32Array(numVertices);
  const tout = new Int32Array(numVertices);
  tin.fill(-1);
  tout.fill(-1);

  if (nVisited <= 1) {
    if (nVisited === 1) {
      tin[root] = 0;
      tout[root] = 0;
    }
    return { nVisited, dfnum, idom, tin, tout };
  }

  // 2. Build CSR of incoming edges restricted strictly to reachable vertices
  const inCount = new Int32Array(numVertices);
  for (let i = 1; i <= nVisited; i++) {
    const u = vertex[i];
    const start = outHead[u];
    const end = outHead[u + 1];
    for (let e = start; e < end; e++) {
      const v = outTo[e];
      if (dfnum[v] > 0) {
        inCount[v]++;
      }
    }
  }

  const inHead = new Int32Array(numVertices + 1);
  for (let v = 0; v < numVertices; v++) {
    inHead[v + 1] = inHead[v] + inCount[v];
  }
  const inFrom = new Int32Array(inHead[numVertices]);
  const inCursor = new Int32Array(inHead);

  for (let i = 1; i <= nVisited; i++) {
    const u = vertex[i];
    const start = outHead[u];
    const end = outHead[u + 1];
    for (let e = start; e < end; e++) {
      const v = outTo[e];
      if (dfnum[v] > 0) {
        inFrom[inCursor[v]++] = u;
      }
    }
  }

  // 3. Lengauer-Tarjan semidominators & implicit immediate dominators
  const semi = new Int32Array(numVertices);
  const ancestor = new Int32Array(numVertices);
  const label = new Int32Array(numVertices);
  const bucketHead = new Int32Array(numVertices);
  const bucketNext = new Int32Array(numVertices);
  const compStack = new Int32Array(numVertices);

  ancestor.fill(-1);
  bucketHead.fill(-1);
  bucketNext.fill(-1);

  for (let i = 1; i <= nVisited; i++) {
    const v = vertex[i];
    semi[v] = dfnum[v];
    label[v] = v;
  }

  const compress = (v: number): void => {
    let top = 0;
    let curr = v;
    while (true) {
      const a = ancestor[curr];
      if (a === -1 || ancestor[a] === -1) break;
      compStack[top++] = curr;
      curr = a;
    }
    while (top > 0) {
      const x = compStack[--top];
      const a = ancestor[x];
      if (semi[label[a]] < semi[label[x]]) {
        label[x] = label[a];
      }
      ancestor[x] = ancestor[a];
    }
  };

  const evalNode = (v: number): number => {
    if (ancestor[v] === -1) return v;
    compress(v);
    return label[v];
  };

  for (let i = nVisited; i >= 2; i--) {
    const w = vertex[i];
    const pStart = inHead[w];
    const pEnd = inHead[w + 1];
    for (let e = pStart; e < pEnd; e++) {
      const v = inFrom[e];
      const u = evalNode(v);
      if (semi[u] < semi[w]) {
        semi[w] = semi[u];
      }
    }

    const sdomVertex = vertex[semi[w]];
    bucketNext[w] = bucketHead[sdomVertex];
    bucketHead[sdomVertex] = w;

    const p = parent[w];
    ancestor[w] = p;

    let b = bucketHead[p];
    bucketHead[p] = -1;
    while (b !== -1) {
      const nextB = bucketNext[b];
      bucketNext[b] = -1;
      const u = evalNode(b);
      idom[b] = semi[u] < semi[b] ? u : p;
      b = nextB;
    }
  }

  for (let i = 2; i <= nVisited; i++) {
    const w = vertex[i];
    if (idom[w] !== vertex[semi[w]]) {
      idom[w] = idom[idom[w]];
    }
  }
  idom[root] = -1;

  // 4. Build dominator tree children linked list & iterative Euler tour for O(1) dominates(a, b)
  const childHead = new Int32Array(numVertices);
  const childNext = new Int32Array(numVertices);
  childHead.fill(-1);
  childNext.fill(-1);

  for (let i = 2; i <= nVisited; i++) {
    const w = vertex[i];
    const d = idom[w];
    if (d !== -1) {
      childNext[w] = childHead[d];
      childHead[d] = w;
    }
  }

  const eulerNode = new Int32Array(nVisited);
  const eulerChild = new Int32Array(nVisited);
  let esp = 0;
  let timer = 0;

  eulerNode[0] = root;
  eulerChild[0] = childHead[root];
  tin[root] = timer++;
  esp = 1;

  while (esp > 0) {
    const top = esp - 1;
    const u = eulerNode[top];
    const c = eulerChild[top];
    if (c !== -1) {
      eulerChild[top] = childNext[c];
      tin[c] = timer++;
      eulerNode[esp] = c;
      eulerChild[esp] = childHead[c];
      esp++;
    } else {
      tout[u] = timer - 1;
      esp--;
    }
  }

  return { nVisited, dfnum, idom, tin, tout };
}

function buildCsr(
  numVertices: number,
  edgeFrom: Int32Array,
  edgeTo: Int32Array,
  edgeCount: number
): { head: Int32Array; to: Int32Array } {
  const counts = new Int32Array(numVertices);
  for (let i = 0; i < edgeCount; i++) {
    counts[edgeFrom[i]]++;
  }
  const head = new Int32Array(numVertices + 1);
  for (let v = 0; v < numVertices; v++) {
    head[v + 1] = head[v] + counts[v];
  }
  const to = new Int32Array(edgeCount);
  const cursor = new Int32Array(head);
  for (let i = 0; i < edgeCount; i++) {
    const u = edgeFrom[i];
    to[cursor[u]++] = edgeTo[i];
  }
  return { head, to };
}

/**
 * Computes the exact immediate dominator map for an arbitrary directed graph
 * rooted at `rootId`. Exposed for direct graph-theory verification & reuse.
 */
export function computeDominatorTree(
  rootId: string,
  nodeIds: Iterable<string>,
  edges: Iterable<{ from: string; to: string }>,
  options?: { includeDominatorSets?: boolean }
): {
  immediateDominator: Record<string, string | null>;
  dominatorSets: Record<string, string[]>;
  reachableIds: Set<string>;
  dominates: (ancestorId: string, descendantId: string) => boolean;
} {
  const idList: string[] = [];
  const idToIdx = new Map<string, number>();
  const ensureId = (id: string): number => {
    let idx = idToIdx.get(id);
    if (idx === undefined) {
      idx = idList.length;
      idList.push(id);
      idToIdx.set(id, idx);
    }
    return idx;
  };

  ensureId(rootId);
  for (const id of nodeIds) ensureId(id);

  const edgeArr: Array<{ u: number; v: number }> = [];
  for (const e of edges) {
    const u = ensureId(e.from);
    const v = ensureId(e.to);
    edgeArr.push({ u, v });
  }

  const numVertices = idList.length;
  const edgeFrom = new Int32Array(edgeArr.length);
  const edgeTo = new Int32Array(edgeArr.length);
  for (let i = 0; i < edgeArr.length; i++) {
    edgeFrom[i] = edgeArr[i].u;
    edgeTo[i] = edgeArr[i].v;
  }

  const { head, to } = buildCsr(numVertices, edgeFrom, edgeTo, edgeArr.length);
  const rootIdx = idToIdx.get(rootId)!;
  const lt = runLengauerTarjanCsr(numVertices, rootIdx, head, to);

  const materializeSets = options?.includeDominatorSets ?? numVertices <= 512;
  const immediateDominator: Record<string, string | null> = {};
  const dominatorSets: Record<string, string[]> = {};
  const reachableIds = new Set<string>();

  for (let v = 0; v < numVertices; v++) {
    if (lt.dfnum[v] === 0) continue;
    const id = idList[v];
    reachableIds.add(id);
    const d = lt.idom[v];
    immediateDominator[id] = d === -1 ? null : idList[d];

    if (materializeSets) {
      const domChain: string[] = [];
      let cur = v;
      while (cur !== -1) {
        domChain.push(idList[cur]);
        cur = lt.idom[cur];
      }
      dominatorSets[id] = domChain;
    }
  }

  const dominates = (ancestorId: string, descendantId: string): boolean => {
    const a = idToIdx.get(ancestorId);
    const b = idToIdx.get(descendantId);
    if (a === undefined || b === undefined) return false;
    if (lt.dfnum[a] === 0 || lt.dfnum[b] === 0) return false;
    return lt.tin[a] <= lt.tin[b] && lt.tout[b] <= lt.tout[a];
  };

  return { immediateDominator, dominatorSets, reachableIds, dominates };
}

/**
 * Exact iterative O(V + E) Tarjan bridge & articulation-point finder on the
 * undirected projection of the live attack graph (handles parallel multi-edges cleanly).
 */
export function findTarjanBridges(
  nodes: Iterable<GraphNode> | Map<string, GraphNode>,
  edges: Iterable<GraphEdge> | Map<string, GraphEdge>,
  excludedCutIds?: Set<string>
): TarjanBridgeResult {
  const nodeArr = asArray(nodes);
  const edgeArr = asArray(edges).filter((e) => !excludedCutIds?.has(e.cutId));

  const idList: string[] = [];
  const idToIdx = new Map<string, number>();
  const ensureId = (id: string): number => {
    let idx = idToIdx.get(id);
    if (idx === undefined) {
      idx = idList.length;
      idList.push(id);
      idToIdx.set(id, idx);
    }
    return idx;
  };

  for (const n of nodeArr) ensureId(n.id);
  for (const e of edgeArr) {
    ensureId(e.from);
    ensureId(e.to);
  }

  const n = idList.length;
  const m = edgeArr.length;
  if (n === 0 || m === 0) {
    return {
      bridgeEdgeIds: new Set(),
      bridgeCutIds: new Set(),
      articulationNodeIds: new Set(),
    };
  }

  // Build undirected adjacency CSR storing neighbor vertex + original edge index
  const deg = new Int32Array(n);
  const edgeU = new Int32Array(m);
  const edgeV = new Int32Array(m);
  for (let i = 0; i < m; i++) {
    const u = idToIdx.get(edgeArr[i].from)!;
    const v = idToIdx.get(edgeArr[i].to)!;
    edgeU[i] = u;
    edgeV[i] = v;
    if (u !== v) {
      deg[u]++;
      deg[v]++;
    }
  }

  const head = new Int32Array(n + 1);
  for (let i = 0; i < n; i++) head[i + 1] = head[i] + deg[i];
  const adjTo = new Int32Array(head[n]);
  const adjEdge = new Int32Array(head[n]);
  const cur = new Int32Array(head);

  for (let i = 0; i < m; i++) {
    const u = edgeU[i];
    const v = edgeV[i];
    if (u === v) continue;
    const pu = cur[u]++;
    adjTo[pu] = v;
    adjEdge[pu] = i;
    const pv = cur[v]++;
    adjTo[pv] = u;
    adjEdge[pv] = i;
  }

  const disc = new Int32Array(n);
  const low = new Int32Array(n);
  const parentEdge = new Int32Array(n);
  const parentNode = new Int32Array(n);
  const childCount = new Int32Array(n);
  const isArticulation = new Uint8Array(n);
  parentEdge.fill(-1);
  parentNode.fill(-1);

  const stackNode = new Int32Array(n);
  const stackPtr = new Int32Array(n);
  const bridgeEdgeIds = new Set<string>();
  const bridgeCutIds = new Set<string>();
  let timer = 0;

  for (let start = 0; start < n; start++) {
    if (disc[start] !== 0) continue;
    timer++;
    disc[start] = timer;
    low[start] = timer;
    stackNode[0] = start;
    stackPtr[0] = head[start];
    let sp = 1;

    while (sp > 0) {
      const top = sp - 1;
      const u = stackNode[top];
      const end = head[u + 1];
      let ptr = stackPtr[top];

      if (ptr < end) {
        const v = adjTo[ptr];
        const eIdx = adjEdge[ptr];
        stackPtr[top] = ptr + 1;

        if (eIdx === parentEdge[u]) continue;

        if (disc[v] === 0) {
          parentNode[v] = u;
          parentEdge[v] = eIdx;
          childCount[u]++;
          timer++;
          disc[v] = timer;
          low[v] = timer;
          stackNode[sp] = v;
          stackPtr[sp] = head[v];
          sp++;
        } else if (disc[v] < low[u]) {
          low[u] = disc[v];
        }
      } else {
        sp--;
        const p = parentNode[u];
        if (p !== -1) {
          if (low[u] < low[p]) low[p] = low[u];
          if (low[u] > disc[p]) {
            const pe = parentEdge[u];
            bridgeEdgeIds.add(edgeArr[pe].id);
            bridgeCutIds.add(edgeArr[pe].cutId);
          }
          if (parentNode[p] !== -1 && low[u] >= disc[p]) {
            isArticulation[p] = 1;
          }
        } else if (childCount[u] > 1) {
          isArticulation[u] = 1;
        }
      }
    }
  }

  const articulationNodeIds = new Set<string>();
  for (let i = 0; i < n; i++) {
    if (isArticulation[i] === 1) articulationNodeIds.add(idList[i]);
  }

  return { bridgeEdgeIds, bridgeCutIds, articulationNodeIds };
}

function extractPathEdgeIds(p: DominatorPathLike): string[] {
  if (p.edgeIds && p.edgeIds.length > 0) return p.edgeIds;
  if (p.steps && p.steps.length > 0) return p.steps.map((s) => s.edgeId);
  return [];
}

/**
 * Extended internal result attached cleanly for zero-allocation solver consumption
 * while satisfying the exact locked `DominatorAnalysis` contract in `types.ts`.
 */
export interface DominatorAnalysisDetailed extends DominatorAnalysis {
  /** Exact broken pair keys per cutId for every cut in `exactSingleCutPairCounts`. */
  exactBrokenPairKeysByCut: Record<string, string[]>;
  /** Active affected pair keys per remediable cutId. */
  affectedPairKeysByCut: Record<string, string[]>;
  /** Exact dominator equivalence representative map: dominatedCutId -> dominatingCutId. */
  dominatedByCutId: Record<string, string>;
}

/**
 * Computes exact Lengauer-Tarjan forward dominators (from virtual super-entry),
 * per-target reverse vertex post-dominators, AND exact edge-split post-dominators
 * to certify 0-detour bridges and exact single-cut broken-pair counts with ZERO MVCC queries.
 */
export function computeAttackDominators(
  nodes: Iterable<GraphNode> | Map<string, GraphNode>,
  edges: Iterable<GraphEdge> | Map<string, GraphEdge>,
  activePaths: Array<AttackPath | DominatorPathLike>,
  options?: DominatorOptions
): DominatorAnalysisDetailed {
  const start = performance.now();
  const excludedCutIds = options?.excludedCutIds;
  const nodeArr = asArray(nodes);
  const liveEdges = asArray(edges).filter((e) => !excludedCutIds?.has(e.cutId));

  // 1. Index all vertices densely 0..V-1
  const idList: string[] = [];
  const idToIdx = new Map<string, number>();
  const ensureId = (id: string): number => {
    let idx = idToIdx.get(id);
    if (idx === undefined) {
      idx = idList.length;
      idList.push(id);
      idToIdx.set(id, idx);
    }
    return idx;
  };

  const entrySet = new Set<string>(options?.entryIds ?? []);
  const targetSet = new Set<string>(options?.targetIds ?? []);

  for (const n of nodeArr) {
    ensureId(n.id);
    if (activePaths.length === 0) {
      if (n.isEntryPoint) entrySet.add(n.id);
      if (n.tierZero) targetSet.add(n.id);
    }
  }
  for (const e of liveEdges) {
    ensureId(e.from);
    ensureId(e.to);
  }
  for (const p of activePaths) {
    ensureId(p.entryId);
    ensureId(p.targetId);
    entrySet.add(p.entryId);
    targetSet.add(p.targetId);
  }

  const numNodes = idList.length;
  const numEdges = liveEdges.length;

  // 2. Forward Dominator Tree from virtual super-source `$super_entry$` (index numNodes)
  const superSourceIdx = numNodes;
  const activeEntryIndices = [...entrySet]
    .map((id) => idToIdx.get(id))
    .filter((idx): idx is number => idx !== undefined);

  const fwdEdgeTotal = numEdges + activeEntryIndices.length;
  const fwdFrom = new Int32Array(fwdEdgeTotal);
  const fwdTo = new Int32Array(fwdEdgeTotal);
  let fp = 0;
  for (const eIdx of activeEntryIndices) {
    fwdFrom[fp] = superSourceIdx;
    fwdTo[fp] = eIdx;
    fp++;
  }
  const liveEdgeU = new Int32Array(numEdges);
  const liveEdgeV = new Int32Array(numEdges);
  for (let i = 0; i < numEdges; i++) {
    const u = idToIdx.get(liveEdges[i].from)!;
    const v = idToIdx.get(liveEdges[i].to)!;
    liveEdgeU[i] = u;
    liveEdgeV[i] = v;
    fwdFrom[fp] = u;
    fwdTo[fp] = v;
    fp++;
  }

  const fwdCsr = buildCsr(numNodes + 1, fwdFrom, fwdTo, fwdEdgeTotal);
  const fwdLt = runLengauerTarjanCsr(numNodes + 1, superSourceIdx, fwdCsr.head, fwdCsr.to);

  const immediateDominator: Record<string, string | null> = {};
  for (let v = 0; v < numNodes; v++) {
    if (fwdLt.dfnum[v] === 0) continue;
    const d = fwdLt.idom[v];
    immediateDominator[idList[v]] = d === -1 || d === superSourceIdx ? null : idList[d];
  }

  // 3. Build shared reverse vertex CSR AND reverse edge-split CSR (V + E vertices)
  //    In edge-split reversed graph:
  //    - vertex 0..numNodes-1 are real graph nodes
  //    - vertex numNodes + i represents liveEdges[i] = (u -> v)
  //    - reversed edges: v -> (numNodes + i) and (numNodes + i) -> u
  const revVertCsr = buildCsr(numNodes, liveEdgeV, liveEdgeU, numEdges);

  const splitVertices = numNodes + numEdges;
  const splitFrom = new Int32Array(numEdges * 2);
  const splitTo = new Int32Array(numEdges * 2);
  for (let i = 0; i < numEdges; i++) {
    const splitIdx = numNodes + i;
    splitFrom[2 * i] = liveEdgeV[i];
    splitTo[2 * i] = splitIdx;
    splitFrom[2 * i + 1] = splitIdx;
    splitTo[2 * i + 1] = liveEdgeU[i];
  }
  const splitCsr = buildCsr(splitVertices, splitFrom, splitTo, numEdges * 2);

  // Map edgeId -> edge index and cutId -> live edge indices
  const edgeIdToIdx = new Map<string, number>();
  const cutToLiveEdgeIndices = new Map<string, number[]>();
  const cutSampleEdge = new Map<string, GraphEdge>();

  for (let i = 0; i < numEdges; i++) {
    const e = liveEdges[i];
    edgeIdToIdx.set(e.id, i);
    // DEF-DOM-01: a cut may only be certified through edges that applying the cut actually removes.
    // Permanent edges (remediable === false) and edges without a cutId survive every cut set
    // (same predicate as isEdgeRemovedByCuts), so they must never witness edge-split dominance or
    // count towards the per-target edge multiplicity used for exact single-cut pair counts.
    if (e.remediable !== false && e.cutId) {
      let list = cutToLiveEdgeIndices.get(e.cutId);
      if (!list) {
        list = [];
        cutToLiveEdgeIndices.set(e.cutId, list);
      }
      list.push(i);
    }
    const prev = cutSampleEdge.get(e.cutId);
    if (!prev || (!prev.remediable && e.remediable)) {
      cutSampleEdge.set(e.cutId, e);
    }
  }

  // Group active paths by target and record active affected pairs per remediable cutId
  const activePairsByTarget = new Map<string, Array<{ key: string; entryId: string; entryIdx: number; targetId: string }>>();
  const affectedPairsByCut = new Map<string, Map<string, { entryId: string; entryIdx: number; targetId: string }>>();

  for (const p of activePaths) {
    const entryIdx = idToIdx.get(p.entryId);
    if (entryIdx === undefined) continue;
    const pairKey = `${p.entryId}=>${p.targetId}`;

    let tList = activePairsByTarget.get(p.targetId);
    if (!tList) {
      tList = [];
      activePairsByTarget.set(p.targetId, tList);
    }
    tList.push({ key: pairKey, entryId: p.entryId, entryIdx, targetId: p.targetId });

    const seenCutsOnPath = new Set<string>();
    for (const eid of extractPathEdgeIds(p)) {
      const eIdx = edgeIdToIdx.get(eid);
      if (eIdx === undefined) continue;
      const e = liveEdges[eIdx];
      if (!e.remediable) continue;
      if (options?.costSpecs) {
        const spec = options.costSpecs.get(e.cutId);
        if (spec && !Number.isFinite(spec.effectiveCost)) continue;
      }
      if (seenCutsOnPath.has(e.cutId)) continue;
      seenCutsOnPath.add(e.cutId);

      let cmap = affectedPairsByCut.get(e.cutId);
      if (!cmap) {
        cmap = new Map();
        affectedPairsByCut.set(e.cutId, cmap);
      }
      cmap.set(pairKey, { entryId: p.entryId, entryIdx, targetId: p.targetId });
    }
  }

  // 4. Per-target reverse vertex post-dominator tree + edge-split post-dominator tree
  const postDominatorsByTarget: Record<string, Record<string, string | null>> = {};
  const splitDomByTarget = new Map<string, LengauerTarjanResult>();

  for (const targetId of targetSet) {
    const tIdx = idToIdx.get(targetId);
    if (tIdx === undefined) continue;

    // Vertex-level post-dominators
    const vLt = runLengauerTarjanCsr(numNodes, tIdx, revVertCsr.head, revVertCsr.to);
    const pdomMap: Record<string, string | null> = {};
    for (let v = 0; v < numNodes; v++) {
      if (vLt.dfnum[v] === 0) continue;
      const d = vLt.idom[v];
      pdomMap[idList[v]] = d === -1 ? null : idList[d];
    }
    postDominatorsByTarget[targetId] = pdomMap;

    // Edge-split post-dominators (for exact O(1) edge dominance queries)
    if (activePairsByTarget.has(targetId) || activePaths.length === 0) {
      const sLt = runLengauerTarjanCsr(splitVertices, tIdx, splitCsr.head, splitCsr.to);
      splitDomByTarget.set(targetId, sLt);
    }
  }

  // 5. Exact single-cut broken-pair certification & certified 0-detour bridges
  const exactSingleCutPairCounts: Record<string, number> = {};
  const exactBrokenPairKeysByCut: Record<string, string[]> = {};
  const affectedPairKeysByCut: Record<string, string[]> = {};
  const certifiedBridges: DominatorBridge[] = [];

  for (const [cutId, affectedMap] of affectedPairsByCut.entries()) {
    const edgeIndices = cutToLiveEdgeIndices.get(cutId) ?? [];
    affectedPairKeysByCut[cutId] = [...affectedMap.keys()].sort();

    // Check per-target edge multiplicity and O(1) split post-dominance
    const dominatedPairs: string[] = [];
    const dominatedEntries = new Set<string>();
    const dominatedTargets = new Set<string>();
    const dominatedEdgeIds = new Set<string>();
    let allAffectedTargetsUncoupled = true;

    // Group affected pairs by target to check edge reachability multiplicity per target
    const targetsChecked = new Set<string>();
    for (const { targetId } of affectedMap.values()) {
      if (targetsChecked.has(targetId)) continue;
      targetsChecked.add(targetId);
      const sLt = splitDomByTarget.get(targetId);
      if (!sLt) {
        allAffectedTargetsUncoupled = false;
        continue;
      }
      let reachableCutEdgesForTarget = 0;
      for (const eIdx of edgeIndices) {
        if (sLt.dfnum[numNodes + eIdx] > 0) {
          reachableCutEdgesForTarget++;
          if (reachableCutEdgesForTarget > 1) {
            allAffectedTargetsUncoupled = false;
            break;
          }
        }
      }
    }

    for (const [pairKey, info] of affectedMap.entries()) {
      const sLt = splitDomByTarget.get(info.targetId);
      if (!sLt || sLt.dfnum[info.entryIdx] === 0) continue;

      const eTin = sLt.tin[info.entryIdx];
      const eTout = sLt.tout[info.entryIdx];

      let pairDominated = false;
      for (const eIdx of edgeIndices) {
        const splitIdx = numNodes + eIdx;
        if (sLt.dfnum[splitIdx] === 0) continue;
        // splitIdx dominates entryIdx in reversed graph iff removing edge eIdx disconnects entry -> target!
        if (sLt.tin[splitIdx] <= eTin && eTout <= sLt.tout[splitIdx]) {
          pairDominated = true;
          dominatedEdgeIds.add(liveEdges[eIdx].id);
        }
      }

      if (pairDominated) {
        dominatedPairs.push(pairKey);
        dominatedEntries.add(info.entryId);
        dominatedTargets.add(info.targetId);
      }
    }

    const totalAffected = affectedMap.size;
    const allAffectedGuaranteedBroken = dominatedPairs.length === totalAffected && totalAffected > 0;

    // Mathematically EXACT single-cut count holds when:
    //  (a) at most 1 edge of `cutId` is reachable per affected target (uncoupled), OR
    //  (b) every affected pair is already individually post-dominated by an edge of `cutId` (upper bound = lower bound!).
    if (allAffectedTargetsUncoupled || allAffectedGuaranteedBroken) {
      exactSingleCutPairCounts[cutId] = dominatedPairs.length;
      exactBrokenPairKeysByCut[cutId] = dominatedPairs.sort();
    }

    if (dominatedPairs.length > 0) {
      certifiedBridges.push({
        cutId,
        edgeIds: [...dominatedEdgeIds].sort(),
        targetIds: [...dominatedTargets].sort(),
        dominatedEntryIds: [...dominatedEntries].sort(),
        dominatedPairCount: dominatedPairs.length,
        guaranteedZeroDetour: allAffectedGuaranteedBroken,
      });
    }
  }

  certifiedBridges.sort((a, b) => {
    if (b.dominatedPairCount !== a.dominatedPairCount) return b.dominatedPairCount - a.dominatedPairCount;
    if (a.guaranteedZeroDetour !== b.guaranteedZeroDetour) return a.guaranteedZeroDetour ? -1 : 1;
    return a.cutId.localeCompare(b.cutId);
  });

  // 6. Dominator Equivalence-Class Pruning (serial chains with identical 0-detour pair coverage)
  const dominatedCutIds: string[] = [];
  const dominatedByCutId: Record<string, string> = {};

  // Group all guaranteed 0-detour cuts by their exact sorted broken-pair signature
  const signatureGroups = new Map<string, string[]>();
  for (const bridge of certifiedBridges) {
    if (!bridge.guaranteedZeroDetour || bridge.dominatedPairCount === 0) continue;
    const brokenKeys = exactBrokenPairKeysByCut[bridge.cutId];
    const affectedKeys = affectedPairKeysByCut[bridge.cutId];
    if (!brokenKeys || !affectedKeys || brokenKeys.length !== affectedKeys.length) continue;

    const sig = brokenKeys.join('\x1f');
    let grp = signatureGroups.get(sig);
    if (!grp) {
      grp = [];
      signatureGroups.set(sig, grp);
    }
    grp.push(bridge.cutId);
  }

  const getCutCost = (cid: string): number => {
    if (options?.unweighted) return 1;
    const spec = options?.costSpecs?.get(cid);
    if (spec) return spec.effectiveCost;
    const edge = cutSampleEdge.get(cid);
    return edge?.remediationCost ?? 1;
  };

  const getCutSeverityRank = (cid: string): number => {
    const edge = cutSampleEdge.get(cid);
    return edge ? SEVERITY_RANK[edge.severity] : 0;
  };

  for (const grp of signatureGroups.values()) {
    if (grp.length <= 1) continue;
    // Winner has lowest effectiveCost; ties preserve exact Safe-CELF tie-breaker (severity desc, cid asc)
    grp.sort((a, b) => {
      const ca = getCutCost(a);
      const cb = getCutCost(b);
      if (Math.abs(ca - cb) > 1e-9) return ca - cb;
      const sa = getCutSeverityRank(a);
      const sb = getCutSeverityRank(b);
      if (sa !== sb) return sb - sa;
      return a.localeCompare(b);
    });
    const rep = grp[0];
    for (let i = 1; i < grp.length; i++) {
      dominatedCutIds.push(grp[i]);
      dominatedByCutId[grp[i]] = rep;
    }
  }
  dominatedCutIds.sort();

  return {
    immediateDominator,
    postDominatorsByTarget,
    certifiedBridges,
    dominatedCutIds,
    exactSingleCutPairCounts,
    elapsedMs: Number((performance.now() - start).toFixed(3)),
    exactBrokenPairKeysByCut,
    affectedPairKeysByCut,
    dominatedByCutId,
  };
}

/**
 * Drops strictly dominated higher-or-equal-cost cuts inside serial dominator
 * equivalence classes while preserving 100.0% minimal-cut optimality.
 *
 * A candidate `c2` is pruned ONLY when another active candidate `c1` in the same
 * batch is mathematically proven via `domAnalysis` to:
 *  1. Break the EXACT SAME (or strictly larger) set of active pairs as `c2` with
 *     zero surviving detours (`B(c2) == A(c2) <= B(c1)`), AND
 *  2. Have strictly lower `effectiveCost` (or equal `effectiveCost` with strictly
 *     better deterministic tie-break when `B(c1) == B(c2)`).
 */
export function pruneCandidatesByDominators<T extends { cutId?: string; cid?: string }>(
  candidates: T[],
  domAnalysis: DominatorAnalysis | DominatorAnalysisDetailed,
  costSpecs?: Map<string, CutCostSpec>,
  options?: { unweighted?: boolean; severityByCut?: Map<string, Severity> }
): PruneCandidatesResult<T> {
  if (candidates.length <= 1) {
    return { kept: [...candidates], prunedCutIds: [], dominatorMap: {} };
  }

  const getId = (c: T): string => c.cutId ?? c.cid ?? '';
  const candSet = new Set(candidates.map(getId).filter(Boolean));
  const unweighted = Boolean(options?.unweighted);

  const getCost = (cid: string): number => {
    if (unweighted) return 1;
    const spec = costSpecs?.get(cid);
    return spec ? spec.effectiveCost : 1;
  };

  const getSev = (cid: string): number => {
    const s = options?.severityByCut?.get(cid);
    return s ? SEVERITY_RANK[s] : 0;
  };

  const detailed = domAnalysis as Partial<DominatorAnalysisDetailed>;
  const brokenMap = detailed.exactBrokenPairKeysByCut;
  const affectedMap = detailed.affectedPairKeysByCut;

  const prunedSet = new Set<string>();
  const dominatorMap: Record<string, string> = {};

  if (brokenMap && affectedMap) {
    // Build guaranteed 0-detour bridge signatures across active candidates
    interface BridgeInfo {
      cid: string;
      cost: number;
      sev: number;
      brokenSet: Set<string>;
      sig: string;
      zeroDetour: boolean;
    }

    const activeBridges: BridgeInfo[] = [];
    const bySignature = new Map<string, BridgeInfo[]>();

    for (const cid of candSet) {
      const broken = brokenMap[cid];
      const affected = affectedMap[cid];
      if (!broken || !affected || broken.length === 0) continue;
      const cost = getCost(cid);
      if (!Number.isFinite(cost)) continue;

      const zeroDetour = broken.length === affected.length;
      const info: BridgeInfo = {
        cid,
        cost,
        sev: getSev(cid),
        brokenSet: new Set(broken),
        sig: broken.join('\x1f'),
        zeroDetour,
      };
      activeBridges.push(info);

      if (zeroDetour) {
        let grp = bySignature.get(info.sig);
        if (!grp) {
          grp = [];
          bySignature.set(info.sig, grp);
        }
        grp.push(info);
      }
    }

    // Rule 1: Exact same-equivalence-class serial chain pruning (O(K log K))
    const survivors: BridgeInfo[] = [];
    for (const grp of bySignature.values()) {
      grp.sort((a, b) => {
        if (Math.abs(a.cost - b.cost) > 1e-9) return a.cost - b.cost;
        if (a.sev !== b.sev) return b.sev - a.sev;
        return a.cid.localeCompare(b.cid);
      });
      const rep = grp[0];
      survivors.push(rep);
      for (let i = 1; i < grp.length; i++) {
        prunedSet.add(grp[i].cid);
        dominatorMap[grp[i].cid] = rep.cid;
      }
    }

    // Rule 2: Strict-superset domination (if c1 breaks strict superset of c2's entire affected set at <= cost!)
    // Bounded to reasonable candidate count so this stays sub-millisecond.
    const supersetPool = activeBridges
      .filter((b) => !prunedSet.has(b.cid))
      .sort((a, b) => b.brokenSet.size - a.brokenSet.size || a.cost - b.cost);

    if (supersetPool.length <= 256) {
      for (const sub of survivors) {
        if (prunedSet.has(sub.cid)) continue;
        for (const sup of supersetPool) {
          if (sup.cid === sub.cid || prunedSet.has(sup.cid)) continue;
          if (sup.brokenSet.size <= sub.brokenSet.size) break;
          if (sup.cost > sub.cost + 1e-9) continue;

          let containsAll = true;
          for (const k of sub.brokenSet) {
            if (!sup.brokenSet.has(k)) {
              containsAll = false;
              break;
            }
          }
          if (containsAll) {
            prunedSet.add(sub.cid);
            dominatorMap[sub.cid] = sup.cid;
            break;
          }
        }
      }
    }
  } else {
    // Fallback when caller passes a plain DominatorAnalysis without extended maps
    const bridgeByCut = new Map(domAnalysis.certifiedBridges.map((b) => [b.cutId, b]));
    const byKey = new Map<string, string[]>();
    for (const cid of candSet) {
      const b = bridgeByCut.get(cid);
      if (!b || !b.guaranteedZeroDetour || b.dominatedPairCount === 0) continue;
      const key = `${b.dominatedEntryIds.join(',')}::${b.targetIds.join(',')}::${b.dominatedPairCount}`;
      let grp = byKey.get(key);
      if (!grp) {
        grp = [];
        byKey.set(key, grp);
      }
      grp.push(cid);
    }
    for (const grp of byKey.values()) {
      if (grp.length <= 1) continue;
      grp.sort((a, b) => {
        const ca = getCost(a);
        const cb = getCost(b);
        if (Math.abs(ca - cb) > 1e-9) return ca - cb;
        const sa = getSev(a);
        const sb = getSev(b);
        if (sa !== sb) return sb - sa;
        return a.localeCompare(b);
      });
      const rep = grp[0];
      for (let i = 1; i < grp.length; i++) {
        prunedSet.add(grp[i]);
        dominatorMap[grp[i]] = rep;
      }
    }
  }

  const kept = candidates.filter((c) => !prunedSet.has(getId(c)));
  return {
    kept,
    prunedCutIds: [...prunedSet].sort(),
    dominatorMap,
  };
}
