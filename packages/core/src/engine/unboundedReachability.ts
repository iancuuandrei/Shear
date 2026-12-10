import type { GraphEdge, GraphNode } from '../model/types.js';

export interface UndeclaredEndpointEdge {
  edgeId: string;
  from: string;
  to: string;
  missingFrom: boolean;
  missingTo: boolean;
}

export interface GraphIntegrityReport {
  valid: boolean;
  duplicateNodeIds: string[];
  undeclaredEndpointEdges: UndeclaredEndpointEdge[];
  errors: string[];
}

export interface ExactReachableWitness {
  entryId: string;
  targetId: string;
  hops: number;
  nodeIds: string[];
  edgeIds: string[];
  cutIds: string[];
}

export type ExactReachabilityMode = 'count-only' | 'first-witness' | 'all-witnesses';

export interface ExactReachabilityOptions {
  /**
   * Witness materialization mode:
   * - `'count-only'`: strict O(|T|(|V|+|E|)) time & O(|V|) memory with ZERO path array allocations.
   * - `'first-witness'`: strict O(|T|(|V|+|E|)) time & O(|V|) memory, materializing at most 1 shortest witness.
   * - `'all-witnesses'` (default): materializes all reachable `(entry, target)` shortest witnesses.
   */
  mode?: ExactReachabilityMode;
  /** Throw an Error if duplicate node IDs or edges with undeclared endpoints are present (default: false). */
  strictValidation?: boolean;
}

export interface ExactReachabilityResult {
  reachablePairs: number;
  targetsReached: string[];
  /** Unique `:AttackEntry` node IDs that can reach at least one `:TierZero` target (always populated in O(|V|)). */
  reachedEntryIds?: string[];
  witnesses: ExactReachableWitness[];
  maxHopsObserved: number;
  unboundedCertified: true;
  /** Structured graph-integrity errors (duplicate node IDs or undeclared edge endpoints). */
  invalidGraphErrors?: string[];
  /** Edges dropped because `from` or `to` was not declared in `nodes`. */
  undeclaredEndpointEdges?: UndeclaredEndpointEdge[];
  elapsedMs: number;
}

export interface SccCondensationResult {
  componentCount: number;
  nodeToComponent: Map<string, number>;
  components: string[][];
  cyclicComponentCount: number;
  invalidGraphErrors?: string[];
  undeclaredEndpointEdges?: UndeclaredEndpointEdge[];
}

export interface ZeroReachabilityCertificate {
  certified: boolean;
  residualReachablePairs: number;
  counterexampleWitness: ExactReachableWitness | null;
  invalidGraphErrors?: string[];
  undeclaredEndpointEdges?: UndeclaredEndpointEdge[];
  elapsedMs: number;
}

function nowMs(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

/**
 * Shared canonical predicate determining whether an edge is removed by applying `cutSet`.
 *
 * CRITICAL INVARIANT: A permanent (`remediable === false`) edge is NEVER removed even if it
 * shares a `cutId` string with a remediable edge in `cutSet`.
 */
export function isEdgeRemovedByCuts(
  edge: Pick<GraphEdge, 'remediable' | 'cutId'>,
  cutSet?: ReadonlySet<string> | null
): boolean {
  return Boolean(
    cutSet &&
      cutSet.size > 0 &&
      edge.remediable !== false &&
      edge.cutId &&
      cutSet.has(edge.cutId)
  );
}

/**
 * Validates structural graph integrity in O(|V| + |E|):
 * - Detects duplicate node IDs in `nodes`.
 * - Detects edges referencing undeclared `from` or `to` node IDs not present in `nodes`.
 */
export function validateGraphIntegrity(
  nodes: Iterable<GraphNode>,
  edges: Iterable<GraphEdge>
): GraphIntegrityReport {
  const seenNodes = new Set<string>();
  const duplicateSet = new Set<string>();
  for (const node of nodes) {
    if (seenNodes.has(node.id)) {
      duplicateSet.add(node.id);
    } else {
      seenNodes.add(node.id);
    }
  }

  const duplicateNodeIds = [...duplicateSet].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const undeclaredEndpointEdges: UndeclaredEndpointEdge[] = [];

  for (const edge of edges) {
    const missingFrom = !seenNodes.has(edge.from);
    const missingTo = !seenNodes.has(edge.to);
    if (missingFrom || missingTo) {
      undeclaredEndpointEdges.push({
        edgeId: edge.id,
        from: edge.from,
        to: edge.to,
        missingFrom,
        missingTo,
      });
    }
  }

  const errors: string[] = [];
  for (const dupId of duplicateNodeIds) {
    errors.push(`Duplicate node ID declared in graph: "${dupId}"`);
  }
  for (const bad of undeclaredEndpointEdges) {
    const missingDesc =
      bad.missingFrom && bad.missingTo
        ? `from="${bad.from}" and to="${bad.to}"`
        : bad.missingFrom
          ? `from="${bad.from}"`
          : `to="${bad.to}"`;
    errors.push(`Edge "${bad.edgeId}" references undeclared endpoint ${missingDesc}`);
  }

  return {
    valid: duplicateNodeIds.length === 0 && undeclaredEndpointEdges.length === 0,
    duplicateNodeIds,
    undeclaredEndpointEdges,
    errors,
  };
}

/**
 * Iterative Tarjan Strongly Connected Components (SCC) condensation on a flat CSR graph.
 *
 * Strictly zero recursion (stack-safe on 50,000+ node chains and dense cyclic graphs),
 * running in O(|V| + |E|) time and memory. A component is counted as cyclic when it has
 * more than one vertex OR consists of a single vertex with an active self-loop.
 */
export function condenseScc(
  nodes: Iterable<GraphNode>,
  edges: Iterable<GraphEdge>,
  excludedCutIds?: ReadonlySet<string>,
  options?: { strictValidation?: boolean }
): SccCondensationResult {
  const nodeIds: string[] = [];
  const idToIdx = new Map<string, number>();
  const duplicateSet = new Set<string>();
  for (const node of nodes) {
    if (idToIdx.has(node.id)) {
      duplicateSet.add(node.id);
      continue;
    }
    idToIdx.set(node.id, nodeIds.length);
    nodeIds.push(node.id);
  }

  const n = nodeIds.length;
  const outDeg = new Int32Array(n);
  const hasSelfLoop = new Uint8Array(n);
  const validFrom: number[] = [];
  const validTo: number[] = [];
  const undeclaredEndpointEdges: UndeclaredEndpointEdge[] = [];

  for (const edge of edges) {
    const u = idToIdx.get(edge.from);
    const v = idToIdx.get(edge.to);
    if (u === undefined || v === undefined) {
      undeclaredEndpointEdges.push({
        edgeId: edge.id,
        from: edge.from,
        to: edge.to,
        missingFrom: u === undefined,
        missingTo: v === undefined,
      });
      continue;
    }
    if (isEdgeRemovedByCuts(edge, excludedCutIds)) continue;
    if (u === v) {
      hasSelfLoop[u] = 1;
      continue;
    }
    validFrom.push(u);
    validTo.push(v);
    outDeg[u]++;
  }

  const invalidGraphErrors: string[] = [];
  if (duplicateSet.size > 0) {
    for (const dupId of [...duplicateSet].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
      invalidGraphErrors.push(`Duplicate node ID declared in graph: "${dupId}"`);
    }
  }
  for (const bad of undeclaredEndpointEdges) {
    const missingDesc =
      bad.missingFrom && bad.missingTo
        ? `from="${bad.from}" and to="${bad.to}"`
        : bad.missingFrom
          ? `from="${bad.from}"`
          : `to="${bad.to}"`;
    invalidGraphErrors.push(`Edge "${bad.edgeId}" references undeclared endpoint ${missingDesc}`);
  }
  if (options?.strictValidation && invalidGraphErrors.length > 0) {
    throw new Error(`Graph integrity validation failed: ${invalidGraphErrors[0]}`);
  }

  if (n === 0) {
    return {
      componentCount: 0,
      nodeToComponent: new Map(),
      components: [],
      cyclicComponentCount: 0,
      invalidGraphErrors,
      undeclaredEndpointEdges,
    };
  }

  const m = validFrom.length;
  const outHead = new Int32Array(n + 1);
  for (let i = 0; i < n; i++) {
    outHead[i + 1] = outHead[i] + outDeg[i];
  }
  const outTo = new Int32Array(m);
  const cursor = new Int32Array(outHead.subarray(0, n));
  for (let i = 0; i < m; i++) {
    const u = validFrom[i];
    outTo[cursor[u]++] = validTo[i];
  }

  // Iterative Tarjan SCC using flat Int32Arrays (zero JS call-stack recursion)
  const index = new Int32Array(n).fill(-1);
  const lowlink = new Int32Array(n);
  const onStack = new Uint8Array(n);
  const tarjanStack = new Int32Array(n);
  const callNode = new Int32Array(n);
  const callEdgePtr = new Int32Array(n);

  let tarjanTop = 0;
  let nextIndex = 0;
  const components: string[][] = [];
  const nodeToComponent = new Map<string, number>();
  let cyclicComponentCount = 0;

  for (let start = 0; start < n; start++) {
    if (index[start] !== -1) continue;

    index[start] = nextIndex;
    lowlink[start] = nextIndex;
    nextIndex++;
    tarjanStack[tarjanTop++] = start;
    onStack[start] = 1;
    callNode[0] = start;
    callEdgePtr[0] = outHead[start];
    let callTop = 1;

    while (callTop > 0) {
      const frame = callTop - 1;
      const u = callNode[frame];
      const end = outHead[u + 1];
      const ptr = callEdgePtr[frame];

      if (ptr < end) {
        const v = outTo[ptr];
        callEdgePtr[frame] = ptr + 1;

        if (index[v] === -1) {
          index[v] = nextIndex;
          lowlink[v] = nextIndex;
          nextIndex++;
          tarjanStack[tarjanTop++] = v;
          onStack[v] = 1;
          callNode[callTop] = v;
          callEdgePtr[callTop] = outHead[v];
          callTop++;
        } else if (onStack[v] === 1) {
          if (index[v] < lowlink[u]) {
            lowlink[u] = index[v];
          }
        }
      } else {
        callTop--;
        if (callTop > 0) {
          const parent = callNode[callTop - 1];
          if (lowlink[u] < lowlink[parent]) {
            lowlink[parent] = lowlink[u];
          }
        }

        if (lowlink[u] === index[u]) {
          const compIdx = components.length;
          const comp: string[] = [];
          let selfLoopInComp = false;
          let w = -1;
          do {
            w = tarjanStack[--tarjanTop];
            onStack[w] = 0;
            const wid = nodeIds[w];
            comp.push(wid);
            nodeToComponent.set(wid, compIdx);
            if (hasSelfLoop[w] === 1) selfLoopInComp = true;
          } while (w !== u);
          components.push(comp);
          if (comp.length > 1 || selfLoopInComp) {
            cyclicComponentCount++;
          }
        }
      }
    }
  }

  return {
    componentCount: components.length,
    nodeToComponent,
    components,
    cyclicComponentCount,
    invalidGraphErrors,
    undeclaredEndpointEdges,
  };
}

/**
 * Exact Unbounded Reverse Multi-Source Reachability Certification.
 *
 * Performs exact reverse BFS from every `:TierZero` target (`O(|T| * (|V| + |E|))`, |T| <= 5)
 * with strictly unbounded path depth (`1..infinity`), safe on arbitrary chains and dense cycles.
 *
 * - `'count-only'`: returns exact `reachablePairs`, `targetsReached`, `reachedEntryIds`, and
 *   `maxHopsObserved` with ZERO witness path array allocations (`O(|V|)` memory).
 * - `'first-witness'`: returns exact counts plus at most 1 shortest counterexample witness (`O(|V|)` memory).
 * - `'all-witnesses'` (default): materializes one shortest witness per reachable `(AttackEntry, TierZero)` pair.
 */
export function computeExactUnboundedReachability(
  nodes: Iterable<GraphNode>,
  edges: Iterable<GraphEdge>,
  cutIds?: Iterable<string>,
  options?: ExactReachabilityOptions
): ExactReachabilityResult {
  const t0 = nowMs();
  const mode: ExactReachabilityMode = options?.mode ?? 'all-witnesses';

  const excludedSet =
    cutIds === undefined
      ? null
      : cutIds instanceof Set
        ? (cutIds as ReadonlySet<string>)
        : new Set(cutIds);

  const nodeList: GraphNode[] = [];
  const idToIdx = new Map<string, number>();
  const tierZeroIndices: number[] = [];
  const duplicateSet = new Set<string>();

  for (const node of nodes) {
    if (idToIdx.has(node.id)) {
      duplicateSet.add(node.id);
      continue;
    }
    const idx = nodeList.length;
    idToIdx.set(node.id, idx);
    nodeList.push(node);
    if (node.tierZero) {
      tierZeroIndices.push(idx);
    }
  }

  const n = nodeList.length;
  const activeEdges: GraphEdge[] = [];
  const activeFrom: number[] = [];
  const activeTo: number[] = [];
  const inDeg = new Int32Array(n);
  const undeclaredEndpointEdges: UndeclaredEndpointEdge[] = [];

  for (const edge of edges) {
    const u = idToIdx.get(edge.from);
    const v = idToIdx.get(edge.to);
    if (u === undefined || v === undefined) {
      undeclaredEndpointEdges.push({
        edgeId: edge.id,
        from: edge.from,
        to: edge.to,
        missingFrom: u === undefined,
        missingTo: v === undefined,
      });
      continue;
    }
    if (isEdgeRemovedByCuts(edge, excludedSet)) continue;
    activeEdges.push(edge);
    activeFrom.push(u);
    activeTo.push(v);
    inDeg[v]++;
  }

  const invalidGraphErrors: string[] = [];
  if (duplicateSet.size > 0) {
    for (const dupId of [...duplicateSet].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
      invalidGraphErrors.push(`Duplicate node ID declared in graph: "${dupId}"`);
    }
  }
  for (const bad of undeclaredEndpointEdges) {
    const missingDesc =
      bad.missingFrom && bad.missingTo
        ? `from="${bad.from}" and to="${bad.to}"`
        : bad.missingFrom
          ? `from="${bad.from}"`
          : `to="${bad.to}"`;
    invalidGraphErrors.push(`Edge "${bad.edgeId}" references undeclared endpoint ${missingDesc}`);
  }
  if (options?.strictValidation && invalidGraphErrors.length > 0) {
    throw new Error(`Graph integrity validation failed: ${invalidGraphErrors[0]}`);
  }

  if (n === 0 || tierZeroIndices.length === 0 || activeEdges.length === 0) {
    return {
      reachablePairs: 0,
      targetsReached: [],
      reachedEntryIds: [],
      witnesses: [],
      maxHopsObserved: 0,
      unboundedCertified: true,
      invalidGraphErrors,
      undeclaredEndpointEdges,
      elapsedMs: Number((nowMs() - t0).toFixed(3)),
    };
  }

  const isEntry = new Uint8Array(n);
  let entryCount = 0;
  for (let i = 0; i < n; i++) {
    if (nodeList[i].isEntryPoint) {
      isEntry[i] = 1;
      entryCount++;
    }
  }

  if (entryCount === 0) {
    return {
      reachablePairs: 0,
      targetsReached: [],
      reachedEntryIds: [],
      witnesses: [],
      maxHopsObserved: 0,
      unboundedCertified: true,
      invalidGraphErrors,
      undeclaredEndpointEdges,
      elapsedMs: Number((nowMs() - t0).toFixed(3)),
    };
  }

  // Build flat reverse CSR over active edges: for each active edge u -> v, store incoming (v <- u)
  const m = activeEdges.length;
  const revHead = new Int32Array(n + 1);
  for (let i = 0; i < n; i++) {
    revHead[i + 1] = revHead[i] + inDeg[i];
  }
  const revFrom = new Int32Array(m);
  const revEdgeIdx = new Int32Array(m);
  const revCursor = new Int32Array(revHead.subarray(0, n));
  for (let i = 0; i < m; i++) {
    const v = activeTo[i];
    const pos = revCursor[v]++;
    revFrom[pos] = activeFrom[i];
    revEdgeIdx[pos] = i;
  }

  const needParents = mode !== 'count-only';
  const dist = new Int32Array(n);
  const nextNode = needParents ? new Int32Array(n) : null;
  const nextEdge = needParents ? new Int32Array(n) : null;
  const queue = new Int32Array(n);
  const entryReachedMask = new Uint8Array(n);

  const witnesses: ExactReachableWitness[] = [];
  const targetsReached: string[] = [];
  let reachablePairs = 0;
  let maxHopsObserved = 0;
  let bestSingleWitness: ExactReachableWitness | null = null;

  const reconstructWitness = (entryIdx: number, tzId: string): ExactReachableWitness => {
    const hops = dist[entryIdx];
    const pathNodeIds: string[] = new Array(hops + 1);
    const pathEdgeIds: string[] = new Array(hops);
    const seenCuts = new Set<string>();
    const pathCutIds: string[] = [];

    let cur = entryIdx;
    for (let step = 0; step < hops; step++) {
      pathNodeIds[step] = nodeList[cur].id;
      const edge = activeEdges[nextEdge![cur]];
      pathEdgeIds[step] = edge.id;
      if (edge.remediable !== false && edge.cutId && !seenCuts.has(edge.cutId)) {
        seenCuts.add(edge.cutId);
        pathCutIds.push(edge.cutId);
      }
      cur = nextNode![cur];
    }
    pathNodeIds[hops] = tzId;

    return {
      entryId: nodeList[entryIdx].id,
      targetId: tzId,
      hops,
      nodeIds: pathNodeIds,
      edgeIds: pathEdgeIds,
      cutIds: pathCutIds,
    };
  };

  for (let ti = 0; ti < tierZeroIndices.length; ti++) {
    const tzIdx = tierZeroIndices[ti];
    if (revHead[tzIdx] === revHead[tzIdx + 1]) continue;

    dist.fill(-1);
    dist[tzIdx] = 0;
    if (nextNode && nextEdge) {
      nextNode[tzIdx] = -1;
      nextEdge[tzIdx] = -1;
    }

    let qHead = 0;
    let qTail = 0;
    queue[qTail++] = tzIdx;
    let targetReachedAny = false;
    let firstEntryForTarget = -1;
    const reachedEntries = mode === 'all-witnesses' ? ([] as number[]) : null;

    while (qHead < qTail) {
      const cur = queue[qHead++];
      const nextDist = dist[cur] + 1;
      const start = revHead[cur];
      const end = revHead[cur + 1];
      for (let ei = start; ei < end; ei++) {
        const prev = revFrom[ei];
        if (dist[prev] === -1) {
          dist[prev] = nextDist;
          if (nextNode && nextEdge) {
            nextNode[prev] = cur;
            nextEdge[prev] = revEdgeIdx[ei];
          }
          queue[qTail++] = prev;
          if (isEntry[prev] === 1 && prev !== tzIdx) {
            targetReachedAny = true;
            reachablePairs++;
            entryReachedMask[prev] = 1;
            if (nextDist > maxHopsObserved) {
              maxHopsObserved = nextDist;
            }
            if (mode === 'all-witnesses') {
              reachedEntries!.push(prev);
            } else if (mode === 'first-witness') {
              if (
                firstEntryForTarget === -1 ||
                (nextDist === dist[firstEntryForTarget] &&
                  nodeList[prev].id < nodeList[firstEntryForTarget].id)
              ) {
                firstEntryForTarget = prev;
              }
            }
          }
        }
      }
    }

    if (!targetReachedAny) continue;

    const tzId = nodeList[tzIdx].id;
    targetsReached.push(tzId);

    if (mode === 'first-witness' && firstEntryForTarget !== -1) {
      const candHops = dist[firstEntryForTarget];
      if (
        !bestSingleWitness ||
        candHops < bestSingleWitness.hops ||
        (candHops === bestSingleWitness.hops &&
          (nodeList[firstEntryForTarget].id < bestSingleWitness.entryId ||
            (nodeList[firstEntryForTarget].id === bestSingleWitness.entryId &&
              tzId < bestSingleWitness.targetId)))
      ) {
        bestSingleWitness = reconstructWitness(firstEntryForTarget, tzId);
      }
    } else if (mode === 'all-witnesses' && reachedEntries) {
      for (let ri = 0; ri < reachedEntries.length; ri++) {
        witnesses.push(reconstructWitness(reachedEntries[ri], tzId));
      }
    }
  }

  if (mode === 'first-witness' && bestSingleWitness) {
    witnesses.push(bestSingleWitness);
  } else if (mode === 'all-witnesses') {
    witnesses.sort((a, b) => {
      if (a.hops !== b.hops) return a.hops - b.hops;
      const entryCmp = a.entryId.localeCompare(b.entryId);
      if (entryCmp !== 0) return entryCmp;
      return a.targetId.localeCompare(b.targetId);
    });
  }

  const reachedEntryIds: string[] = [];
  for (let i = 0; i < n; i++) {
    if (entryReachedMask[i] === 1) {
      reachedEntryIds.push(nodeList[i].id);
    }
  }

  return {
    reachablePairs,
    targetsReached,
    reachedEntryIds,
    witnesses,
    maxHopsObserved,
    unboundedCertified: true,
    invalidGraphErrors,
    undeclaredEndpointEdges,
    elapsedMs: Number((nowMs() - t0).toFixed(3)),
  };
}

/**
 * Certifies whether applying `cutIds` eliminates 100% of arbitrary-length (`1..infinity`)
 * paths from every `:AttackEntry` to every `:TierZero` target.
 *
 * Uses `'first-witness'` mode (O(|T|(|V|+|E|)) time, O(|V|) memory) so zero-reachability checks
 * on deep chains never allocate O(|V|^2) witness arrays.
 */
export function certifyZeroReachability(
  nodes: Iterable<GraphNode>,
  edges: Iterable<GraphEdge>,
  cutIds?: Iterable<string>,
  options?: { strictValidation?: boolean }
): ZeroReachabilityCertificate {
  const t0 = nowMs();
  const res = computeExactUnboundedReachability(nodes, edges, cutIds, {
    mode: 'first-witness',
    strictValidation: options?.strictValidation,
  });
  return {
    certified: res.reachablePairs === 0,
    residualReachablePairs: res.reachablePairs,
    counterexampleWitness: res.witnesses[0] ?? null,
    invalidGraphErrors: res.invalidGraphErrors,
    undeclaredEndpointEdges: res.undeclaredEndpointEdges,
    elapsedMs: Number((nowMs() - t0).toFixed(3)),
  };
}
