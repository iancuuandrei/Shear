// Property / metamorphic checks of Shear's mathematical components against the independent
// oracles in graph-oracles.mjs. Each property returns a record:
//   { id, sut, oracle, instances, passes, failures, counterexamples[], notes, proves, doesNotProve }
// Counterexamples are minimised (fewest edges) and kept in the record; run-math-verification.mjs
// persists them to disk. Nothing here changes engine behaviour.
import * as core from '../../../packages/core/dist/index.js';
import * as O from './graph-oracles.mjs';
import { allDigraphs, makeEdge, makeNode, mulberry32, randomGraph, relabel } from './random-graphs.mjs';

export const KNOWN_DEFECT_CLASS = 'cutId-shared-with-permanent-edge';
const stripTiming = (x) => JSON.parse(JSON.stringify(x, (k, v) => (k === 'elapsedMs' || k === 'generatedAt' ? undefined : v)));
const sorted = (xs) => [...xs].sort();
const eqSet = (a, b) => JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));

function record(id, sut, oracle, proves, doesNotProve) {
  return { id, sut, oracle, instances: 0, passes: 0, failures: 0, counterexamples: [], notes: [], proves, doesNotProve };
}
function check(rec, ok, makeCounterexample) {
  rec.instances++;
  if (ok) rec.passes++;
  else { rec.failures++; if (rec.counterexamples.length < 5) rec.counterexamples.push(makeCounterexample()); }
}

/** Greedy edge-deletion minimisation preserving `fails(graph)`. */
export function minimise(graph, fails) {
  let g = { ...graph, edges: [...graph.edges] };
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 0; i < g.edges.length; i++) {
      const cand = { ...g, edges: g.edges.filter((_, j) => j !== i) };
      let f = false;
      try { f = fails(cand); } catch { f = false; }
      if (f) { g = cand; changed = true; break; }
    }
  }
  return g;
}

const SEEDS = (n, base = 1) => Array.from({ length: n }, (_, i) => base + i * 7919);
const shapes = [
  { n: 6, density: 0.35 }, { n: 7, density: 0.3, dag: true }, { n: 8, density: 0.25, entries: 3, targets: 2 },
  { n: 9, density: 0.22, cutShare: 0.3, permanent: 0.2 }, { n: 6, density: 0.5, dag: false, cutShare: 0.4 },
];
const graphFor = (seed, extra = {}) => randomGraph(seed, { ...shapes[seed % shapes.length], ...extra });

// ---------------------------------------------------------------------------------------------
export function pReachability(N = 400) {
  const rec = record('P01-reachability-pairs', 'computeExactUnboundedReachability / certifyZeroReachability',
    'BFS per entry over edges not removed by the cut set',
    'Exact (entry,target) reachable-pair counts and zero-reachability certification agree with BFS on every tested instance, including permanent edges sharing a cutId.',
    'Reachability on graphs outside the generator family (large, BLOCKED/POSSIBLE evidence states).');
  for (const seed of SEEDS(N)) {
    const g = graphFor(seed);
    const rnd = mulberry32(seed);
    const cuts = new Set(Object.keys(g.cutWeights).filter(() => rnd() < 0.3));
    const expected = O.reachablePairs(g, cuts).size;
    const got = core.computeExactUnboundedReachability(g.nodes, g.edges, cuts, { mode: 'count-only' }).reachablePairs;
    const cert = core.certifyZeroReachability(g.nodes, g.edges, cuts).certified;
    check(rec, got === expected && cert === (expected === 0), () => ({ seed, cuts: [...cuts], expected, got, cert, graph: g }));
  }
  return rec;
}

// ---------------------------------------------------------------------------------------------
export function pBridges(N = 400, extra = {}, suffix = '') {
  const rec = record(`P02-certified-bridges-edge-level${suffix}`, 'computeAttackDominators().certifiedBridges',
    'brute force: remove ONE remediable edge of a cut, recompute all active pairs',
    'certifiedBridges equals the set of cuts having a single remediable edge whose removal disconnects >=1 active pair, with exact dominatedPairCount.',
    'Whole-cut (multi-edge) bridge semantics; only witnesses supplied as BFS-shortest paths were tested.');
  const recCut = record(`P03-exact-single-cut-pair-counts${suffix}`, 'computeAttackDominators().exactSingleCutPairCounts',
    'brute force: remove the WHOLE cut (all its removable edges), count broken active pairs',
    'Every count the engine labels "exact" equals the brute-force whole-cut broken-pair count.',
    'Cuts for which the engine declines to emit an exact count (absence is not checked).');
  const def = { instances: 0, cutLevelEqualsEdgeLevel: 0, examples: [] };
  for (const seed of SEEDS(N, 3)) {
    const g = graphFor(seed, extra);
    const paths = O.witnessPaths(g);
    const d = core.computeAttackDominators(g.nodes, g.edges, paths);
    const o = O.bridgeOracle(g);
    const shear = Object.fromEntries(d.certifiedBridges.map((b) => [b.cutId, b.dominatedPairCount]));
    const okBridge = eqSet(Object.keys(shear), o.edgeLevelBridges)
      && o.edgeLevelBridges.every((c) => shear[c] === o.edgeLevel[c].length);
    if (!okBridge) {
      const sh = Object.keys(shear);
      const disputed = [...new Set([...sh.filter((c) => !o.edgeLevelBridges.includes(c)), ...o.edgeLevelBridges.filter((c) => !sh.includes(c)),
        ...sh.filter((c) => o.edgeLevel[c] && o.edgeLevel[c].length !== shear[c])])];
      const mixed = disputed.length > 0 && disputed.every((c) => g.edges.some((e) => e.cutId === c && e.remediable === false));
      const k = mixed ? 'cutId-shared-with-permanent-edge' : 'unclassified';
      (rec.failureClasses ??= {})[k] = (rec.failureClasses[k] ?? 0) + 1;
    }
    check(rec, okBridge, () => {
      const fails = (cand) => {
        const dd = core.computeAttackDominators(cand.nodes, cand.edges, O.witnessPaths(cand));
        return !eqSet(dd.certifiedBridges.map((b) => b.cutId), O.bridgeOracle(cand).edgeLevelBridges);
      };
      const min = minimise(g, fails);
      const dd = core.computeAttackDominators(min.nodes, min.edges, O.witnessPaths(min));
      const sh = dd.certifiedBridges.map((b) => b.cutId), orc = O.bridgeOracle(min);
      const disputed = [...new Set([...sh.filter((c) => !orc.edgeLevelBridges.includes(c)), ...orc.edgeLevelBridges.filter((c) => !sh.includes(c))])];
      const mixedCut = disputed.every((c) => min.edges.some((e) => e.cutId === c && e.remediable === false) && min.edges.some((e) => e.cutId === c && e.remediable !== false));
      return { seed, shear: sh, oracle: orc, disputedCuts: disputed, rootCauseClass: mixedCut ? 'cutId-shared-with-permanent-edge' : 'unclassified', graph: min };
    });
    for (const [c, n] of Object.entries(d.exactSingleCutPairCounts)) {
      const exp = (o.cutLevel[c] ?? []).length;
      if (n !== exp) {
        const k = g.edges.some((e) => e.cutId === c && e.remediable === false) ? 'cutId-shared-with-permanent-edge' : 'unclassified';
        (recCut.failureClasses ??= {})[k] = (recCut.failureClasses[k] ?? 0) + 1;
      }
      check(recCut, n === exp, () => ({ seed, cutId: c, shear: n, oracle: exp,
        rootCauseClass: g.edges.some((e) => e.cutId === c && e.remediable === false) ? 'cutId-shared-with-permanent-edge' : 'unclassified', graph: g }));
    }
    def.instances++;
    if (eqSet(o.cutLevelBridges, o.edgeLevelBridges)) def.cutLevelEqualsEdgeLevel++;
    else if (def.examples.length < 3) def.examples.push({ seed, cutLevel: o.cutLevelBridges, edgeLevel: o.edgeLevelBridges });
  }
  rec.notes.push(`Definitional: whole-cut bridge set == single-edge bridge set on ${def.cutLevelEqualsEdgeLevel}/${def.instances} graphs; they differ only when one cutId spans several edges that are jointly but not individually necessary. The engine implements the single-edge (edge-split post-dominator) definition.`);
  rec.definitionalDifference = def;
  return [rec, recCut];
}

// ---------------------------------------------------------------------------------------------
export function pDominatorTree(N = 300) {
  const rec = record('P04-dominator-tree', 'computeDominatorTree (Lengauer–Tarjan)',
    'naive dominators: d dom v iff deleting d disconnects v from root; idom = strict dominator dominated by all others',
    'Immediate dominators of every reachable vertex match the definition on random digraphs and on ALL 4,096 labelled digraphs with 4 vertices (root fixed).',
    'Graphs with > 4 vertices are sampled, not exhausted.');
  const cmp = (root, ids, edges, ctx) => {
    const t = core.computeDominatorTree(root, ids, edges, { includeDominatorSets: true });
    const o = O.naiveDominators(root, ids, edges);
    const ok = eqSet(t.reachableIds, o.reachable) && [...o.reachable].every((v) => (t.immediateDominator[v] ?? null) === o.idom[v]);
    check(rec, ok, () => ({ ...ctx, root, edges, shear: t.immediateDominator, oracle: o.idom }));
  };
  let exhaustive = 0;
  for (const arcs of allDigraphs(4)) {
    cmp('v0', ['v0', 'v1', 'v2', 'v3'], arcs.map(([u, v]) => ({ from: `v${u}`, to: `v${v}` })), { exhaustive: true });
    exhaustive++;
  }
  for (const seed of SEEDS(N, 5)) {
    const g = graphFor(seed, { n: 10, density: 0.25 });
    cmp('n0', g.nodes.map((n) => n.id), g.edges.map((e) => ({ from: e.from, to: e.to })), { seed });
  }
  rec.notes.push(`${exhaustive} exhaustive 4-vertex digraphs + ${N} random 10-vertex digraphs.`);
  return rec;
}

// ---------------------------------------------------------------------------------------------
function capacityGraph(g, weights) {
  const adj = new Map();
  const arcs = [];
  for (const e of g.edges) {
    if (!adj.has(e.from)) adj.set(e.from, new Map());
    const out = adj.get(e.from);
    let arc = out.get(e.to);
    if (!arc) { arc = { capacity: 0, exactCapacity: 0, permanent: false, cutIds: new Set() }; out.set(e.to, arc); }
    if (arc.permanent) continue;
    if (e.remediable === false) { arc.permanent = true; arc.exactCapacity = Infinity; arc.capacity = 1e9; arc.cutIds.clear(); continue; }
    if (!arc.cutIds.has(e.cutId)) { arc.cutIds.add(e.cutId); arc.exactCapacity += weights[e.cutId]; arc.capacity += Math.max(1, Math.round(weights[e.cutId] * 10)); }
  }
  for (const [u, m] of adj) for (const [v, a] of m) arcs.push({ from: u, to: v, capacity: a.permanent ? Infinity : a.exactCapacity, cutIds: [...a.cutIds] });
  return { adj, arcs };
}

export function pDinic(N = 400) {
  const rec = record('P05-dinic-st-min-cut', 'computeWeightedDinicMinCut / computeMultiTerminalWeightedDinicMinCut',
    'independent BigInt Edmonds–Karp; exhaustive arc-subset enumeration on graphs with <= 14 finite arcs',
    'Max-flow value, unremediable (permanent-only path) flag and validity of the returned min-cut side match on all tested instances, including 1e-6 and 1e9 capacities.',
    'The engine-side capacity graph builder (buildWeightedCapacityGraph) is replaced by an explicit test construction; cost-spec derivation is not exercised.');
  let exhaustiveChecks = 0;
  for (const seed of SEEDS(N, 11)) {
    const weightsMode = seed % 4 === 0 ? 'extreme' : seed % 4 === 1 ? 'tie' : 'int';
    const g = graphFor(seed, { weights: weightsMode });
    const { adj, arcs } = capacityGraph(g, g.cutWeights);
    const multi = seed % 2 === 0;
    const sources = g.nodes.filter((n) => n.isEntryPoint).map((n) => n.id);
    const targets = g.nodes.filter((n) => n.tierZero).map((n) => n.id);
    let res, s, t, testArcs = arcs;
    if (multi) {
      res = core.computeMultiTerminalWeightedDinicMinCut(adj, sources, targets);
      s = '__S'; t = '__T';
      testArcs = [...arcs, ...sources.map((x) => ({ from: s, to: x, capacity: Infinity })), ...targets.map((x) => ({ from: x, to: t, capacity: Infinity }))];
    } else {
      s = sources[0]; t = targets[0];
      res = core.computeWeightedDinicMinCut(adj, s, t);
    }
    const ek = O.edmondsKarp(testArcs, s, t);
    if (!ek.infinite && res.maxFlow !== ek.value) {
      rec.exactValueMismatches = (rec.exactValueMismatches ?? 0) + 1;
      if ((rec.exactMismatchExamples ??= []).length < 3) rec.exactMismatchExamples.push({ seed, ek: ek.value, shear: res.maxFlow, absDiff: Math.abs(ek.value - res.maxFlow) });
    }
    let ok = ek.infinite ? (res.unremediable && res.maxFlow === Infinity)
      : (!res.unremediable && Math.abs(res.maxFlow - ek.value) <= 1e-9 * Math.max(1, ek.value));
    if (ok && !ek.infinite) {
      // the returned source side must define a cut of capacity == maxFlow
      // Arc-level check of the returned source side: boundary arcs (S -> not S, head can still reach t) must
      // form an s-t cut of capacity == maxFlow, and their cutIds must be reported in saturatedCutIds.
      // (Nodes that cannot reach t are omitted from reachableFromSource by the engine; arcs into them are irrelevant.)
      const side = res.reachableFromSource;
      const inS = (x) => x === '__S' ? side.has('__dinic_super_source__') : x === '__T' ? side.has('__dinic_super_sink__') : side.has(x);
      const radj = new Map();
      for (const a of testArcs) { if (!radj.has(a.to)) radj.set(a.to, []); radj.get(a.to).push({ to: a.from }); }
      const canReachT = O.reachableFrom(radj, t);
      const boundary = testArcs.filter((a) => inS(a.from) && !inS(a.to) && canReachT.has(a.to));
      const capB = boundary.reduce((x, a) => x + a.capacity, 0);
      const kept = testArcs.filter((a) => !boundary.includes(a)).map((a) => ({ ...a, capacity: Infinity }));
      const stillConnected = O.edmondsKarp(kept, s, t).infinite;
      const reported = boundary.every((a) => (a.cutIds ?? []).every((c) => res.saturatedCutIds.has(c)));
      ok = !stillConnected && reported && Math.abs(capB - ek.value) <= 1e-9 * Math.max(1, ek.value);
      if (!ok) rec.notes.push(`seed ${seed}: source-side cut check failed (capB=${capB}, ek=${ek.value}, connected=${stillConnected}, reported=${reported})`);
    }
    if (arcs.filter((a) => a.capacity !== Infinity).length <= 14 && !ek.infinite) {
      exhaustiveChecks++;
      const ex = O.exhaustiveArcCut(testArcs, s, t);
      ok = ok && Math.abs(ex - ek.value) <= 1e-6;
    }
    check(rec, ok, () => ({ seed, multi, ek: ek.value, shear: res.maxFlow, unremediable: res.unremediable, arcs: testArcs }));
  }
  rec.notes.push(`${exhaustiveChecks} instances also cross-checked by exhaustive arc-subset enumeration (validates the Edmonds–Karp oracle itself).`);
  return rec;
}

// ---------------------------------------------------------------------------------------------
export function pOptimalCut(N = 300) {
  const recBF = record('P06-exhaustive-brute-force-cut', 'exhaustiveBruteForceOptimalCut',
    'independent subset enumeration over BFS reachability (cost in 1e-6 fixed point)',
    'Optimal cost matches; returned set is feasible and cost-minimal.', 'Instances with > 16 selectable cuts.');
  const recSolve = record('P07-certifying-optimizer', 'solveCertifyingOptimalCut',
    'independent subset enumeration (feasibility, partial optimum, minimum achievable residual)',
    'When provenOptimal, cost equals the exhaustive optimum; selected cuts achieve the minimum achievable residual; infeasible-to-zero instances are reported as such (zeroResidualAchieved=false, remediationComplete=false) with exact minimumAchievableResidual.',
    'Optimality on graphs larger than the enumerable range; timeout/node-limit paths (never triggered here).');
  let infeasibleInstances = 0, notProven = 0;
  for (const seed of SEEDS(N, 13)) {
    const weightsMode = ['int', 'tie', 'extreme', 'unit'][seed % 4];
    const g = graphFor(seed, { weights: weightsMode, permanent: seed % 3 === 0 ? 0.35 : 0.1 });
    let o;
    try { o = O.exhaustiveMinCut(g, g.cutWeights); } catch { continue; }
    if (!o.zeroResidualFeasible) infeasibleInstances++;
    const bf = core.exhaustiveBruteForceOptimalCut(g, g.cutWeights);
    const bfRes = O.reachablePairs(g, new Set(bf.optimalCutIds)).size;
    check(recBF, Math.round(bf.optimalCost * 1e6) === o.optimalCostUnits && bfRes === o.minimumAchievableResidual,
      () => ({ seed, oracle: o, shear: bf, graph: g }));
    const r = core.solveCertifyingOptimalCut(g, { cutWeights: g.cutWeights });
    const c = r.certificate;
    const res = O.reachablePairs(g, new Set(r.selectedCutIds)).size;
    const cost = r.selectedCutIds.reduce((a, x) => a + Math.round(g.cutWeights[x] * 1e6), 0);
    if (!c.provenOptimal) notProven++;
    const ok = res === o.minimumAchievableResidual
      && c.minimumAchievableResidual === o.minimumAchievableResidual
      && c.residualReachablePairs === res
      && Boolean(c.zeroResidualAchieved) === (res === 0)
      && (o.zeroResidualFeasible || c.remediationComplete !== true)
      && (!c.provenOptimal || cost === o.optimalCostUnits)
      && Math.round(c.verifiedCost * 1e6) === cost;
    check(recSolve, ok, () => ({ seed, oracle: o, selected: r.selectedCutIds, certificate: stripTiming(c), graph: g }));
  }
  recSolve.notes.push(`${infeasibleInstances} instances were infeasible-to-zero (permanent edges); ${notProven} certificates not proven optimal.`);
  return [recBF, recSolve];
}

// ---------------------------------------------------------------------------------------------
export function pCertificates(N = 200) {
  const rec = record('P08-certificate-verification', 'verifyRemediationCertificate / verifySecurityCertificate',
    'oracle-constructed forgeries: dropped cut (infeasible), understated cost, suboptimal superset claimed optimal, graph tampered with a bypass edge',
    'Genuine certificates are accepted; every forgery class tested is rejected by both verifiers.',
    'Adversarial forgeries beyond these four mutation classes; cryptographic strength of the digest.');
  const tally = { genuine: 0, droppedCut: 0, understatedCost: 0, suboptimalSuperset: 0, tamperedGraph: 0 };
  for (const seed of SEEDS(N, 17)) {
    const g = graphFor(seed);
    const o = O.exhaustiveMinCut(g, g.cutWeights);
    if (o.initialPairs === 0) continue;
    const r = core.solveCertifyingOptimalCut(g, { cutWeights: g.cutWeights });
    const cert = r.certificate;
    const opts = { cutWeights: g.cutWeights };
    const both = (graph, c) => [core.verifyRemediationCertificate(graph, c, opts).valid, core.verifySecurityCertificate(graph, c, opts).valid];
    const genuine = both(g, cert);
    tally.genuine++;
    check(rec, genuine[0] && genuine[1], () => ({ seed, kind: 'genuine-rejected', genuine }));
    if (cert.selectedCutIds.length) {
      const dropped = cert.selectedCutIds.slice(1);
      if (O.reachablePairs(g, new Set(dropped)).size > o.minimumAchievableResidual) {
        tally.droppedCut++;
        const v = both(g, { ...cert, selectedCutIds: dropped });
        check(rec, !v[0] && !v[1], () => ({ seed, kind: 'dropped-cut-accepted', v }));
      }
      tally.understatedCost++;
      const v2 = both(g, { ...cert, verifiedCost: cert.verifiedCost / 2, incumbentCost: cert.incumbentCost / 2 });
      check(rec, !v2[0] && !v2[1], () => ({ seed, kind: 'understated-cost-accepted', v2 }));
    }
    const extra = o.selectable.find((c) => !cert.selectedCutIds.includes(c));
    if (extra && cert.provenOptimal) {
      tally.suboptimalSuperset++;
      const sel = sorted([...cert.selectedCutIds, extra]);
      const cost = sel.reduce((a, x) => a + g.cutWeights[x], 0);
      const v3 = both(g, { ...cert, selectedCutIds: sel, verifiedCost: cost, incumbentCost: cost });
      check(rec, !v3[0] && !v3[1], () => ({ seed, kind: 'suboptimal-superset-accepted', v3 }));
    }
    const entry = g.nodes.find((n) => n.isEntryPoint).id, tz = g.nodes.find((n) => n.tierZero).id;
    const tampered = { ...g, edges: [...g.edges, makeEdge('e-bypass', entry, tz, 'c-bypass')] };
    tally.tamperedGraph++;
    const v4 = both(tampered, cert);
    check(rec, !v4[0] && !v4[1], () => ({ seed, kind: 'tampered-graph-accepted', v4 }));
  }
  rec.notes.push(`Mutation tallies: ${JSON.stringify(tally)}`);
  return rec;
}

// ---------------------------------------------------------------------------------------------
export function pMargin(N = 300) {
  const rec = record('P09-security-margin', 'analyzeSecurityMargin().clusterMargin',
    'exhaustive enumeration of guard subsets (smallest k regressed guards that open an entry->TierZero path)',
    'M* equals the exhaustive minimum on every tested instance (0 when a live path exists, Infinity when no guard subset opens a path).',
    'Correctness of extractLatentGuards (guards are supplied as input data here).');
  for (const seed of SEEDS(N, 19)) {
    const rnd = mulberry32(seed);
    const g = graphFor(seed, { density: 0.12 });
    const ids = g.nodes.map((n) => n.id);
    const k = 1 + Math.floor(rnd() * 6);
    const guards = Array.from({ length: k }, (_, i) => ({ id: `g${i}`, from: ids[Math.floor(rnd() * ids.length)],
      to: ids[Math.floor(rnd() * ids.length)], guardKind: 'AUTOMOUNT_FALSE', resourceRef: `g${i}`, description: 'synthetic' }));
    const paths = O.witnessPaths(g);
    const m = core.analyzeSecurityMargin(g, paths, guards).clusterMargin;
    const exp = O.exhaustiveMargin(g, guards);
    check(rec, m === exp, () => ({ seed, shear: m, oracle: exp, guards, graph: g }));
  }
  return rec;
}

// ---------------------------------------------------------------------------------------------
export function pAnytime(N = 150) {
  const rec = record('P10-anytime-held-karp', 'sequenceAnytimeRiskIntegral (exact mode, <= 12 steps)',
    'brute-force over all m! orders of sum_k d_k * R(applied before k), R = oracle residual pair count',
    'optimalRiskHours equals the permutation optimum and the returned order attains it (exact subset-risk mode, m <= 7).',
    'Surrogate (additive) mode correctness under inferred prerequisites; optimality of the >12-step Smith heuristic.');
  const recSur = record('P11-anytime-surrogate', 'sequenceAnytimeRiskIntegral (surrogate additive mode)',
    'brute force over m! orders with R(S) = total - sum(risk_i, i in S) (no inferred prerequisites: all steps positive)',
    'Exact optimum under the additive surrogate model.', 'Whether the additive surrogate matches true graph risk.');
  const gap = { instances: 0, optimal: 0, maxGapPct: 0, meanGapPct: 0 };
  for (const seed of SEEDS(N, 23)) {
    const rnd = mulberry32(seed);
    const g = graphFor(seed, { n: 8, density: 0.35, entries: 3, targets: 2 });
    const cuts = Object.keys(g.cutWeights).slice(0, 3 + (seed % 5)); // m = 3..7
    if (cuts.length < 2) continue;
    const durations = Object.fromEntries(cuts.map((c) => [c, [0.25, 0.5, 1, 2, 4, 24][Math.floor(rnd() * 6)]]));
    const R = (applied) => O.reachablePairs(g, new Set(applied)).size;
    const total = R(new Set());
    const steps = cuts.map((c, i) => ({ step: i + 1, cutId: c, title: c, remediationKind: 'none', patch: '', sourceFile: 's',
      sourceLine: 1, pathsBrokenThisStep: 1, pathsRemainingAfter: 0, exposurePctAfter: 0 }));
    const specs = cuts.map((c) => ({ cutId: c, durationHours: durations[c] }));
    const rep = core.sequenceAnytimeRiskIntegral(steps, total, specs, { evaluateSubsetRisk: (s) => R(s) });
    const bf = O.bruteForceSequence(cuts, durations, R);
    const order = rep.orderedSteps.map((s) => s.cutId);
    const attained = O.riskIntegral(order, durations, R);
    const tol = 1e-3 + 1e-6 * bf.optimum;
    check(rec, rep.algorithm === 'held-karp-exact' && Math.abs(rep.optimalRiskHours - bf.optimum) <= tol && Math.abs(attained - bf.optimum) <= 1e-9 * Math.max(1, bf.optimum),
      () => ({ seed, shear: rep.optimalRiskHours, order, attained, oracle: bf, durations }));
    // surrogate additive
    const risks = Object.fromEntries(cuts.map((c) => [c, 1 + Math.floor(rnd() * 20)]));
    const tot = Object.values(risks).reduce((a, b) => a + b, 0);
    const Rs = (applied) => tot - [...applied].reduce((a, c) => a + risks[c], 0);
    const st2 = steps.map((s) => ({ ...s, riskEliminatedThisStep: risks[s.cutId] }));
    const rep2 = core.sequenceAnytimeRiskIntegral(st2, tot, specs);
    const bf2 = O.bruteForceSequence(cuts, durations, Rs);
    check(recSur, Math.abs(rep2.optimalRiskHours - bf2.optimum) <= 1e-3 + 1e-6 * bf2.optimum,
      () => ({ seed, shear: rep2.optimalRiskHours, oracle: bf2, risks, durations }));
  }
  // Heuristic regime (m = 13 > exactDpMaxSteps 12): measured gap vs independent Held-Karp, NOT a pass/fail claim.
  for (const seed of SEEDS(20, 29)) {
    const rnd = mulberry32(seed);
    const cuts = Array.from({ length: 13 }, (_, i) => `k${i}`);
    const durations = Object.fromEntries(cuts.map((c) => [c, [0.25, 0.5, 1, 2, 4, 24][Math.floor(rnd() * 6)]]));
    const risks = Object.fromEntries(cuts.map((c) => [c, 1 + Math.floor(rnd() * 20)]));
    const tot = Object.values(risks).reduce((a, b) => a + b, 0);
    const Rs = (applied) => tot - [...applied].reduce((a, c) => a + risks[c], 0);
    const steps = cuts.map((c, i) => ({ step: i + 1, cutId: c, title: c, remediationKind: 'none', patch: '', sourceFile: 's',
      sourceLine: 1, pathsBrokenThisStep: 1, pathsRemainingAfter: 0, exposurePctAfter: 0, riskEliminatedThisStep: risks[c] }));
    const rep = core.sequenceAnytimeRiskIntegral(steps, tot, cuts.map((c) => ({ cutId: c, durationHours: durations[c] })));
    const hk = O.heldKarpSequence(cuts, durations, Rs);
    const g2 = 100 * (rep.optimalRiskHours - hk.optimum) / hk.optimum;
    gap.instances++; if (g2 <= 1e-6) gap.optimal++; gap.maxGapPct = Math.max(gap.maxGapPct, g2); gap.meanGapPct += g2 / 20;
    gap.algorithm = rep.algorithm;
  }
  rec.notes.push(`Heuristic regime (13 steps, additive model, algorithm=${gap.algorithm}): optimal on ${gap.optimal}/${gap.instances}, mean gap ${gap.meanGapPct.toFixed(4)}%, max gap ${gap.maxGapPct.toFixed(4)}% vs independent Held-Karp. Additive model => Smith's rule is provably optimal (no precedence), so a zero gap is expected.`);
  rec.heuristicGap = gap;
  return [rec, recSur];
}

// ---------------------------------------------------------------------------------------------
export function pMetamorphic(N = 150) {
  const rec = record('P12-metamorphic', 'computeAttackDominators, solveCertifyingOptimalCut, analyzeSecurityMargin, computeExactUnboundedReachability',
    'invariance relations (no oracle answer needed)',
    'Results are invariant under node relabelling + node/edge order shuffling and under adding a disconnected component; duplicating a bridge edge in parallel with a fresh cutId removes that bridge.',
    'Invariance under transformations not tested (e.g. cutId renaming affects deterministic tie-breaks by design).');
  for (const seed of SEEDS(N, 31)) {
    const g = graphFor(seed);
    const { graph: h, map } = relabel(g, seed);
    const pairs = (x) => core.computeExactUnboundedReachability(x.nodes, x.edges, undefined, { mode: 'count-only' }).reachablePairs;
    const opt = (x) => core.solveCertifyingOptimalCut(x, { cutWeights: g.cutWeights }).certificate.verifiedCost;
    const br = (x) => sorted(core.computeAttackDominators(x.nodes, x.edges, O.witnessPaths(x)).certifiedBridges.map((b) => b.cutId));
    const mg = (x) => core.analyzeSecurityMargin(x, O.witnessPaths(x), []).clusterMargin;
    const okRel = pairs(g) === pairs(h) && opt(g) === opt(h) && eqSet(br(g), br(h)) && mg(g) === mg(h);
    if (!okRel) (rec.failureClasses ??= {}).unclassified = (rec.failureClasses.unclassified ?? 0) + 1;
    check(rec, okRel,
      () => ({ seed, relation: 'relabel+shuffle', a: [pairs(g), opt(g), br(g)], b: [pairs(h), opt(h), br(h)] }));
    // disconnected component (its own entry and target, no edges)
    const iso = { ...g, nodes: [...g.nodes, makeNode('z-entry', { entry: true }), makeNode('z-mid'), makeNode('z-tz', { tz: true })],
      edges: [...g.edges, makeEdge('z-e1', 'z-entry', 'z-mid', 'zc1')] };
    const okIso = pairs(g) === pairs(iso) && opt(g) === opt(iso) && eqSet(br(g), br(iso));
    if (!okIso) (rec.failureClasses ??= {}).unclassified = (rec.failureClasses.unclassified ?? 0) + 1;
    check(rec, okIso,
      () => ({ seed, relation: 'disconnected-component' }));
    // parallel duplicate of an edge-level bridge edge kills that bridge
    const o = O.bridgeOracle(g);
    if (o.edgeLevelBridges.length) {
      const c = o.edgeLevelBridges[0];
      const edges = g.edges.filter((e) => e.cutId === c && e.remediable !== false);
      const dup = { ...g, edges: [...g.edges, ...edges.map((e, i) => makeEdge(`dup${i}`, e.from, e.to, `fresh${i}`))] };
      const okDup = !br(dup).includes(c);
      const mixed = g.edges.some((e) => e.cutId === c && e.remediable === false);
      const oracleStillBridge = O.bridgeOracle(dup).edgeLevelBridges.includes(c);
      if (!okDup) { const k = mixed ? KNOWN_DEFECT_CLASS : 'unclassified'; (rec.failureClasses ??= {})[k] = (rec.failureClasses[k] ?? 0) + 1; }
      check(rec, okDup, () => ({ seed, relation: 'parallel-duplicate', cut: c, cutHasPermanentEdge: mixed, oracleStillBridge,
        rootCauseClass: mixed ? KNOWN_DEFECT_CLASS : 'unclassified' }));
    }
  }
  return rec;
}

// ---------------------------------------------------------------------------------------------
export function pDeterminism(N = 100) {
  const rec = record('P13-determinism', 'solveCertifyingOptimalCut, computeAttackDominators, analyzeSecurityMargin, sequenceAnytimeRiskIntegral',
    'byte equality of two runs (timing fields removed)', 'Repeated calls on identical input produce identical outputs.',
    'Determinism across Node versions, platforms or the WASM build.');
  for (const seed of SEEDS(N, 37)) {
    const g = graphFor(seed);
    const paths = O.witnessPaths(g);
    const run = () => JSON.stringify(stripTiming({
      a: core.solveCertifyingOptimalCut(g, { cutWeights: g.cutWeights }),
      b: core.computeAttackDominators(g.nodes, g.edges, paths),
      c: core.analyzeSecurityMargin(g, paths, []),
    }));
    check(rec, run() === run(), () => ({ seed }));
  }
  return rec;
}

export function allProperties(scale = 1) {
  const s = (n) => Math.max(10, Math.round(n * scale));
  return [pReachability(s(400)), ...pBridges(s(400)), ...pBridges(s(400), { permanent: 0 }, '-no-permanent-edges'),
    ...pBridges(s(600), { permanent: 0.3, cutShare: 0.4 }, '-stress-shared-permanent'), pDominatorTree(s(300)), pDinic(s(400)), ...pOptimalCut(s(300)),
    pCertificates(s(200)), pMargin(s(300)), ...pAnytime(s(150)), pMetamorphic(s(150)), pDeterminism(s(100))];
}

// ---------------------------------------------------------------------------------------------
// End-to-end through the Relate store (native driver): Cypher reachability + cost-aware planner.
export async function pAnalyzer(N = 60) {
  const { NativeRelateDriver } = await import('../../../packages/cli/dist/driver.js');
  const recReach = record('P14-relate-cypher-reachability', 'RelateAttackAnalyzer.runAudit().paths (Cypher 25 over native Relate)',
    'BFS reachable (entry,target) pairs', 'The set of (entry,target) pairs returned by the Relate-backed audit equals BFS reachability (graphs within the hop bound).',
    'Graphs whose shortest paths exceed the engine hop bound; WASM driver (see native-wasm-equivalence).');
  const recPlan = record('P15-cost-aware-planner', 'RelateAttackAnalyzer.runAudit({computeMinimalCut, objective}) -> runCostAwareMinimalCut / optimizer',
    'exhaustive subset enumeration (min-cost and unweighted objectives)',
    'Plans reach the minimum achievable residual (pass/fail). Cost optimality and inclusion-minimality are MEASURED (not asserted) against the exhaustive optimum: the default runAudit plan is the Safe-CELF greedy and does not claim proven optimality (planFeasibility carries no optimality flag); proven optimality is the job of solveCertifyingOptimalCut (P07).',
    'That the greedy is optimal; plans on graphs beyond the enumerable range.');
  let redundantPlans = 0;
  let optimal = { 'min-cost': 0, unweighted: 0 }, total = { 'min-cost': 0, unweighted: 0 };
  const gaps = [];
  for (const seed of SEEDS(N, 41)) {
    const g = graphFor(seed);
    for (const e of g.edges) e.remediationCost = g.cutWeights[e.cutId];
    const full = { name: `synth-${seed}`, ...g, stats: {}, warnings: [] };
    const db = new NativeRelateDriver(':memory:');
    try {
      await core.ingestGraphToRelate(db, full, { includeFulltext: false, deduplicateCutSpecs: true });
      const an = new core.RelateAttackAnalyzer(db, full);
      const pre = await an.runAudit({ computeMinimalCut: false });
      const got = new Set(pre.paths.map((p) => O.pairKey(p.entryId, p.targetId)));
      const exp = O.reachablePairs(g);
      check(recReach, eqSet(got, exp), () => ({ seed, shear: [...got], oracle: [...exp], graph: g }));
      for (const objective of ['min-cost', 'unweighted']) {
        const w = objective === 'unweighted' ? Object.fromEntries(Object.keys(g.cutWeights).map((c) => [c, 1])) : g.cutWeights;
        const o = O.exhaustiveMinCut(g, w);
        const r = await an.runAudit({ computeMinimalCut: true, objective });
        const sel = [...new Set(r.minimalCutPlan.map((s) => s.cutId))];
        const res = O.reachablePairs(g, new Set(sel)).size;
        const cost = sel.reduce((a, c) => a + Math.round(w[c] * 1e6), 0);
        total[objective]++;
        if (cost === o.optimalCostUnits) optimal[objective]++;
        else gaps.push({ seed, objective, cost: cost / 1e6, optimum: o.optimalCost });
        const redundant = sel.filter((c) => O.reachablePairs(g, new Set(sel.filter((x) => x !== c))).size === res);
        if (redundant.length) { redundantPlans++; if (gaps.length < 40) gaps.push({ seed, objective, redundantCuts: redundant }); }
        check(recPlan, res === o.minimumAchievableResidual,
          () => ({ seed, objective, selected: sel, residual: res, oracle: { ...o, optimalSets: o.optimalSets.slice(0, 3) }, graph: g }));
      }
    } finally { await db.close(); }
  }
  recPlan.notes.push(`Exact optimum reached: min-cost ${optimal['min-cost']}/${total['min-cost']}, unweighted ${optimal.unweighted}/${total.unweighted}. Plans containing at least one redundant cut (removable without increasing residual): ${redundantPlans}/${total['min-cost'] + total.unweighted}.`);
  recPlan.optimality = { optimal, total, redundantPlans };
  recPlan.gaps = gaps.slice(0, 20);
  return [recReach, recPlan];
}

/** Minimal 3-node reproduction of the certified-bridge defect (see report). */
export function knownBridgeDefectRepro() {
  const g = { nodes: [makeNode('e', { entry: true }), makeNode('a'), makeNode('t', { tz: true })],
    edges: [makeEdge('p1', 'e', 'a', 'X', { remediable: false }), makeEdge('r1', 'a', 't', 'X'), makeEdge('p2', 'a', 't', 'Y', { remediable: false })] };
  const d = core.computeAttackDominators(g.nodes, g.edges, O.witnessPaths(g));
  const residualAfterX = core.computeExactUnboundedReachability(g.nodes, g.edges, new Set(['X']), { mode: 'count-only' }).reachablePairs;
  return { graph: g, certifiedBridges: d.certifiedBridges, exactSingleCutPairCounts: d.exactSingleCutPairCounts,
    engineOwnResidualAfterApplyingX: residualAfterX,
    defectReproduces: d.certifiedBridges.some((b) => b.cutId === 'X' && b.guaranteedZeroDetour) && residualAfterX === 1 };
}
