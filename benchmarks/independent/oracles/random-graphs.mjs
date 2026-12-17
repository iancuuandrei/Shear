// Seeded, domain-neutral random graph generators for property / metamorphic testing.
// Node and cut identifiers are opaque (n0, n1, c0, ...) so no security semantics leak into the tests.

export function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const pick = (rnd, xs) => xs[Math.floor(rnd() * xs.length)];

export function makeNode(id, { entry = false, tz = false } = {}) {
  return { id, name: id, kind: tz ? 'TierZero' : 'Opaque', label: tz ? 'TierZero' : entry ? 'Workload' : 'Opaque',
    namespace: 'ns', tierZero: tz, isEntryPoint: entry, internetExposed: entry, riskScore: 1, summary: id,
    sourceFile: 'synthetic', sourceLine: 1, metadata: {} };
}

export function makeEdge(id, from, to, cutId, { remediable = true, weight } = {}) {
  const e = { id, from, to, kind: 'SYNTHETIC', layer: 'synthetic', technique: 'synthetic', mitreId: 'T0000',
    severity: 'HIGH', weight: 1, remediable, cutId, remediationKind: 'none', remediationTitle: cutId,
    remediationSummary: cutId, remediationPatch: '', reason: 'synthetic', sourceFile: 'synthetic', sourceLine: 1,
    resourceRef: from, evidenceState: 'PROVEN' };
  if (weight !== undefined) e.remediationCost = weight;
  return e;
}

/**
 * Random digraph.
 * @param seed      PRNG seed
 * @param n         number of nodes (>= 3)
 * @param density   edge probability per ordered pair
 * @param dag       forbid back edges (topological order = index)
 * @param entries   number of entry nodes (first indices); targets are the last `targets` indices
 * @param cutShare  probability an edge re-uses an existing cutId (coupled cuts)
 * @param permanent probability an edge is non-remediable
 */
export function randomGraph(seed, { n = 7, density = 0.3, dag = false, entries = 2, targets = 1, cutShare = 0.15,
  permanent = 0.1, weights = 'int' } = {}) {
  const rnd = mulberry32(seed);
  const nodes = [];
  for (let i = 0; i < n; i++) nodes.push(makeNode(`n${i}`, { entry: i < entries, tz: i >= n - targets }));
  const edges = [];
  const cutIds = [];
  for (let u = 0; u < n; u++) for (let v = 0; v < n; v++) {
    if (u === v || (dag && v <= u) || rnd() >= density) continue;
    if (nodes[u].tierZero && rnd() < 0.7) continue; // keep targets mostly sinks
    let cutId;
    if (cutIds.length && rnd() < cutShare) cutId = pick(rnd, cutIds);
    else { cutId = `c${cutIds.length}`; cutIds.push(cutId); }
    edges.push(makeEdge(`e${edges.length}`, `n${u}`, `n${v}`, cutId, { remediable: rnd() >= permanent }));
  }
  const w = {};
  for (const c of cutIds) {
    w[c] = weights === 'unit' ? 1
      : weights === 'tie' ? pick(rnd, [1, 2])
      : weights === 'extreme' ? pick(rnd, [1e-6, 0.04, 3, 60_000_000, 1e9])
      : 1 + Math.floor(rnd() * 9);
  }
  return { nodes, edges, cutWeights: w };
}

/** Re-labels every node id with a fresh opaque name and shuffles node and edge order (metamorphic). */
export function relabel(graph, seed) {
  const rnd = mulberry32(seed ^ 0x9e3779b9);
  const ids = graph.nodes.map((n) => n.id);
  const shuffled = [...ids];
  for (let i = shuffled.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]]; }
  const map = new Map(ids.map((id, i) => [id, `r${shuffled[i].slice(1)}x`]));
  const shuffle = (xs) => { const a = [...xs]; for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
  return {
    map,
    graph: {
      ...graph,
      nodes: shuffle(graph.nodes.map((n) => ({ ...n, id: map.get(n.id), name: map.get(n.id) }))),
      edges: shuffle(graph.edges.map((e) => ({ ...e, from: map.get(e.from), to: map.get(e.to), resourceRef: map.get(e.from) }))),
    },
  };
}

/** Enumerates every simple digraph on k labelled nodes (k <= 4 => 2^12 graphs). */
export function* allDigraphs(k) {
  const arcs = [];
  for (let u = 0; u < k; u++) for (let v = 0; v < k; v++) if (u !== v) arcs.push([u, v]);
  for (let mask = 0; mask < 1 << arcs.length; mask++) yield arcs.filter((_, i) => mask >> i & 1);
}
