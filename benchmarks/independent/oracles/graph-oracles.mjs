// Independent reference oracles for Shear's graph / optimisation components.
//
// NO imports from @shear/core. Every function here is a deliberately naive, brute-force
// implementation of a mathematical definition, so that agreement with the engine is evidence
// of correctness on the tested instances (not a proof for all graphs).
//
// Definitional choices (confirmed against packages/core/src/engine/unboundedReachability.ts):
//  * entries  = nodes with isEntryPoint === true
//  * targets  = nodes with tierZero === true
//  * a pair (e, t) counts only when e !== t
//  * an edge is removed by a cut set S iff edge.remediable !== false && edge.cutId in S
//    (a permanent edge is NEVER removed even if it shares a cutId with a remediable edge)
//  * computeExactUnboundedReachability does NOT filter evidenceState; the certifying optimizer
//    projects BLOCKED edges away. The random generators in random-graphs.mjs therefore emit only
//    PROVEN edges, and `skipBlocked` is offered as an explicit option.
//  * edges referencing undeclared nodes are ignored (engine behaviour).

export const pairKey = (e, t) => `${e}=>${t}`;

export function isRemoved(edge, cutSet) {
  return Boolean(cutSet && cutSet.size > 0 && edge.remediable !== false && edge.cutId && cutSet.has(edge.cutId));
}

function adjacency(graph, keep) {
  const ids = new Set(graph.nodes.map((n) => n.id));
  const adj = new Map();
  for (const e of graph.edges) {
    if (!ids.has(e.from) || !ids.has(e.to)) continue;
    if (!keep(e)) continue;
    if (!adj.has(e.from)) adj.set(e.from, []);
    adj.get(e.from).push(e);
  }
  return adj;
}

export function reachableFrom(adj, start) {
  const seen = new Set([start]);
  const q = [start];
  while (q.length) {
    const u = q.shift();
    for (const e of adj.get(u) ?? []) if (!seen.has(e.to)) { seen.add(e.to); q.push(e.to); }
  }
  return seen;
}

/** Set of `entry=>target` keys reachable after removing cutSet (and optionally a set of edge ids). */
export function reachablePairs(graph, cutSet = new Set(), { removedEdgeIds = null, skipBlocked = false } = {}) {
  const adj = adjacency(graph, (e) => !isRemoved(e, cutSet) && !(removedEdgeIds && removedEdgeIds.has(e.id))
    && !(skipBlocked && e.evidenceState === 'BLOCKED'));
  const targets = new Set(graph.nodes.filter((n) => n.tierZero).map((n) => n.id));
  const pairs = new Set();
  for (const n of graph.nodes) {
    if (!n.isEntryPoint) continue;
    for (const v of reachableFrom(adj, n.id)) if (targets.has(v) && v !== n.id) pairs.add(pairKey(n.id, v));
  }
  return pairs;
}

/** One BFS-shortest witness path (edge ids) per reachable pair, used as `activePaths` input. */
export function witnessPaths(graph, cutSet = new Set()) {
  const adj = adjacency(graph, (e) => !isRemoved(e, cutSet));
  const targets = new Set(graph.nodes.filter((n) => n.tierZero).map((n) => n.id));
  const out = [];
  for (const n of graph.nodes) {
    if (!n.isEntryPoint) continue;
    const parent = new Map([[n.id, null]]);
    const q = [n.id];
    while (q.length) {
      const u = q.shift();
      for (const e of adj.get(u) ?? []) if (!parent.has(e.to)) { parent.set(e.to, e); q.push(e.to); }
    }
    for (const t of [...targets].sort()) {
      if (t === n.id || !parent.has(t)) continue;
      const edgeIds = [];
      for (let cur = t; cur !== n.id; cur = parent.get(cur).from) edgeIds.unshift(parent.get(cur).id);
      out.push({ entryId: n.id, targetId: t, edgeIds, steps: edgeIds.map((id) => ({ edgeId: id })), hops: edgeIds.length });
    }
  }
  return out;
}

const remediableCutIds = (graph) => [...new Set(graph.edges.filter((e) => e.remediable !== false && e.cutId).map((e) => e.cutId))].sort();

/**
 * Bridges by brute force.
 *  cutLevel[c]  = active pairs broken by removing every removable edge of cutId c (whole-cut semantics)
 *  edgeLevel[c] = active pairs broken by removing ONE remediable edge of c alone (single-edge dominance)
 *  maximal      = cut-level bridges whose broken set is not a strict subset of another cut's broken set
 */
export function bridgeOracle(graph) {
  const active = reachablePairs(graph);
  const cutLevel = {}, edgeLevel = {};
  for (const c of remediableCutIds(graph)) {
    const rem = reachablePairs(graph, new Set([c]));
    const broken = [...active].filter((p) => !rem.has(p)).sort();
    if (broken.length) cutLevel[c] = broken;
    const eb = new Set();
    for (const e of graph.edges.filter((x) => x.cutId === c && x.remediable !== false)) {
      const r = reachablePairs(graph, new Set(), { removedEdgeIds: new Set([e.id]) });
      for (const p of active) if (!r.has(p)) eb.add(p);
    }
    if (eb.size) edgeLevel[c] = [...eb].sort();
  }
  const maximal = Object.keys(cutLevel).filter((c) => !Object.keys(cutLevel).some((o) => o !== c
    && cutLevel[o].length > cutLevel[c].length && cutLevel[c].every((p) => cutLevel[o].includes(p)))).sort();
  return { activePairs: [...active].sort(), cutLevel, edgeLevel, cutLevelBridges: Object.keys(cutLevel).sort(),
    edgeLevelBridges: Object.keys(edgeLevel).sort(), maximalBridges: maximal };
}

/** Naive dominators: d dom v iff v reachable from root and every root->v path passes d (d === v and root included). */
export function naiveDominators(rootId, nodeIds, edges) {
  const all = [...new Set([rootId, ...nodeIds, ...edges.flatMap((e) => [e.from, e.to])])];
  const adjOf = (skip) => {
    const adj = new Map();
    for (const e of edges) {
      if (e.from === skip || e.to === skip) continue;
      if (!adj.has(e.from)) adj.set(e.from, []);
      adj.get(e.from).push(e);
    }
    return adj;
  };
  const reach = reachableFrom(adjOf(null), rootId);
  const dom = {};
  for (const v of reach) dom[v] = new Set([v, rootId]);
  for (const d of all) {
    if (d === rootId || !reach.has(d)) continue;
    const r = reachableFrom(adjOf(d), rootId);
    for (const v of reach) if (v !== d && !r.has(v)) dom[v].add(d);
  }
  const idom = {};
  for (const v of reach) {
    if (v === rootId) { idom[v] = null; continue; }
    const strict = [...dom[v]].filter((d) => d !== v);
    // immediate dominator = the strict dominator dominated by all other strict dominators
    idom[v] = strict.find((d) => strict.every((o) => dom[d].has(o))) ?? null;
  }
  return { reachable: reach, dom, idom };
}

const units = (w) => Math.round(w * 1_000_000);

/**
 * Exhaustive optimal cut (engine objective, see certifyingOptimizer.ts):
 *  minimumAchievable = pairs that remain even when every selectable cut is applied (irremediable)
 *  feasible subset   = residual pairs === minimumAchievable
 *  optimum           = minimum total weight (fixed-point 1e-6 units), tie -> fewer cuts.
 * Returns optimum cost, minimum cardinality optimum, and all optimal subsets.
 */
export function exhaustiveMinCut(graph, weights, { excluded = new Set(), maxCuts = 16 } = {}) {
  const cuts = remediableCutIds(graph).filter((c) => !excluded.has(c) && weights[c] !== Infinity);
  if (cuts.length > maxCuts) throw new Error(`too many cuts ${cuts.length}`);
  const initial = reachablePairs(graph);
  const floor = reachablePairs(graph, new Set(cuts));
  let bestCost = Infinity, bestCard = Infinity, bestSets = [], minCard = Infinity;
  for (let mask = 0; mask < 1 << cuts.length; mask++) {
    const S = cuts.filter((_, i) => mask >> i & 1);
    const res = reachablePairs(graph, new Set(S));
    if (res.size !== floor.size) continue;
    const cost = S.reduce((a, c) => a + units(weights[c] ?? 1), 0);
    if (S.length < minCard) minCard = S.length;
    if (cost < bestCost || (cost === bestCost && S.length < bestCard)) { bestCost = cost; bestCard = S.length; bestSets = [S]; }
    else if (cost === bestCost && S.length === bestCard) bestSets.push(S);
  }
  return { selectable: cuts, initialPairs: initial.size, minimumAchievableResidual: floor.size,
    zeroResidualFeasible: floor.size === 0, optimalCostUnits: bestCost, optimalCost: bestCost / 1_000_000,
    optimalCardinalityAtOptimalCost: bestCard, minimumCardinality: minCard, optimalSets: bestSets };
}

/**
 * Edmonds–Karp max-flow over BigInt capacities (scaled by `scale`), arc = (u, v, cap|Infinity).
 * Parallel arcs are summed. Returns { value (Number, unscaled), infinite, sourceSide }.
 */
export function edmondsKarp(arcs, s, t, scale = 1_000_000) {
  const INF = 10n ** 30n;
  const cap = new Map();
  const nbr = new Map();
  const key = (u, v) => `${u}\u0000${v}`;
  const add = (u, v, c) => {
    cap.set(key(u, v), (cap.get(key(u, v)) ?? 0n) + c);
    if (!cap.has(key(v, u))) cap.set(key(v, u), 0n);
    for (const [a, b] of [[u, v], [v, u]]) { if (!nbr.has(a)) nbr.set(a, new Set()); nbr.get(a).add(b); }
  };
  for (const { from, to, capacity } of arcs) {
    if (from === to) continue;
    add(from, to, capacity === Infinity ? INF : BigInt(Math.round(capacity * scale)));
  }
  let flow = 0n;
  for (;;) {
    const par = new Map([[s, null]]);
    const q = [s];
    while (q.length && !par.has(t)) {
      const u = q.shift();
      for (const v of nbr.get(u) ?? []) if (!par.has(v) && cap.get(key(u, v)) > 0n) { par.set(v, u); q.push(v); }
    }
    if (!par.has(t)) {
      return { value: flow >= INF ? Infinity : Number(flow) / scale, infinite: flow >= INF, sourceSide: new Set(par.keys()) };
    }
    let b = INF * 4n;
    for (let v = t; par.get(v) !== null; v = par.get(v)) { const c = cap.get(key(par.get(v), v)); if (c < b) b = c; }
    for (let v = t; par.get(v) !== null; v = par.get(v)) {
      const u = par.get(v);
      cap.set(key(u, v), cap.get(key(u, v)) - b);
      cap.set(key(v, u), cap.get(key(v, u)) + b);
    }
    flow += b;
    if (flow >= INF) return { value: Infinity, infinite: true, sourceSide: new Set() };
  }
}

/** Exhaustive arc-subset min cut (for tiny graphs): min total capacity of finite arcs whose removal disconnects s from t. */
export function exhaustiveArcCut(arcs, s, t) {
  const finite = arcs.filter((a) => a.capacity !== Infinity && a.from !== a.to);
  let best = Infinity;
  for (let mask = 0; mask < 1 << finite.length; mask++) {
    const removed = new Set(finite.filter((_, i) => mask >> i & 1));
    const adj = new Map();
    for (const a of arcs) {
      if (removed.has(a)) continue;
      if (!adj.has(a.from)) adj.set(a.from, []);
      adj.get(a.from).push(a);
    }
    if (reachableFrom(adj, s).has(t)) continue;
    const c = [...removed].reduce((x, a) => x + units(a.capacity), 0);
    if (c < best) best = c;
  }
  return best === Infinity ? Infinity : best / 1_000_000;
}

/**
 * Security margin by exhaustive guard-subset enumeration (definition in securityMargin.ts docs:
 * minimum number of latent guards that must regress to open an entry -> TierZero path).
 * Live edges are ALL graph edges (the engine does not apply cuts here). Guards are an INPUT: the
 * engine's extractLatentGuards output is accepted as data, its extraction is NOT verified here.
 */
export function exhaustiveMargin(graph, guards, extraEntryIds = []) {
  const targets = new Set(graph.nodes.filter((n) => n.tierZero).map((n) => n.id));
  const entries = new Set([...graph.nodes.filter((n) => n.isEntryPoint).map((n) => n.id), ...extraEntryIds]);
  for (const g of guards) if (g.from === 'entry:internet' || g.from === 'entry:phishing-or-cred-stuffing') entries.add(g.from);
  const opens = (subset) => {
    const adj = new Map();
    for (const e of [...graph.edges, ...subset]) {
      if (!adj.has(e.from)) adj.set(e.from, []);
      adj.get(e.from).push(e);
    }
    for (const en of entries) for (const v of reachableFrom(adj, en)) if (targets.has(v)) return true;
    return false;
  };
  if (opens([])) return 0;
  const k = guards.length;
  if (k > 18) throw new Error('too many guards for exhaustive margin');
  let best = Infinity;
  for (let mask = 1; mask < 1 << k; mask++) {
    let pop = 0;
    for (let i = 0; i < k; i++) if (mask >> i & 1) pop++;
    if (pop >= best) continue;
    if (opens(guards.filter((_, i) => mask >> i & 1))) best = pop;
  }
  return best;
}

/** Anytime risk integral of an order: sum_k d[pi_k] * R(applied before step k). */
export function riskIntegral(order, durations, residualRisk) {
  const applied = new Set();
  let total = 0;
  for (const c of order) { total += durations[c] * residualRisk(applied); applied.add(c); }
  return total;
}

export function permutations(xs) {
  if (xs.length <= 1) return [xs.slice()];
  const out = [];
  xs.forEach((x, i) => { for (const p of permutations([...xs.slice(0, i), ...xs.slice(i + 1)])) out.push([x, ...p]); });
  return out;
}

/** Brute-force optimum over all m! orders. */
export function bruteForceSequence(cuts, durations, residualRisk) {
  let best = Infinity, bestOrder = null;
  for (const p of permutations(cuts)) {
    const v = riskIntegral(p, durations, residualRisk);
    if (v < best - 1e-12) { best = v; bestOrder = p; }
  }
  return { optimum: best, order: bestOrder };
}

/** Independent Held-Karp subset DP (validated against bruteForceSequence on small m). */
export function heldKarpSequence(cuts, durations, residualRisk) {
  const m = cuts.length;
  const R = new Float64Array(1 << m);
  for (let mask = 0; mask < 1 << m; mask++) R[mask] = residualRisk(new Set(cuts.filter((_, i) => mask >> i & 1)));
  const dp = new Float64Array(1 << m).fill(Infinity);
  dp[0] = 0;
  for (let mask = 0; mask < 1 << m; mask++) {
    if (dp[mask] === Infinity) continue;
    for (let i = 0; i < m; i++) if (!(mask >> i & 1)) {
      const v = dp[mask] + durations[cuts[i]] * R[mask];
      if (v < dp[mask | 1 << i]) dp[mask | 1 << i] = v;
    }
  }
  return { optimum: dp[(1 << m) - 1] };
}
