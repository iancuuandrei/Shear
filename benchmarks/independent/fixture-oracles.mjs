#!/usr/bin/env node
// Independent reference checks for two perfect fixture scores.
//
// S14/F2 (12/12 virtual-patch plans): exhaustive enumeration of all subsets of remediable cutIds with a plain BFS
//   (entries = isEntryPoint, targets = tierZero, BLOCKED edges ignored) gives the true minimum number of cuts to
//   zero residual; compared with the authored expectedMinCutsToZero and with Shear's own plan.
// S21/F8 (4/4 temporal bisect): for every snapshot, plain BFS on the compiled graph decides whether any
//   entry->TierZero pair exists; the oracle's guilty commit is the first commit whose pair set gains a pair that
//   its parent lacked after the last clean state. Compared with expectedGuiltySeq.
//   Shared implementation: snapshots are compiled by Shear's parser (compileClusterGraph); only reachability and
//   the bisection decision are independent. The authored timelines remain the only labels.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const core = await import(pathToFileURL(path.join(ROOT, 'packages/core/dist/index.js')).href);
const { NativeRelateDriver } = await import(pathToFileURL(path.join(ROOT, 'packages/cli/dist/driver.js')).href);
const OUT = path.join(process.env.SHEAR_AUDIT_OUT ?? path.join(ROOT, 'benchmarks', 'results', 'complete-audit'), 'fixture-oracles');

export function reachablePairs(graph, removed = new Set()) {
  const adj = new Map();
  for (const e of graph.edges) {
    if (e.evidenceState === 'BLOCKED') continue;
    if (e.remediable && removed.has(e.cutId)) continue;
    (adj.get(e.from) ?? adj.set(e.from, []).get(e.from)).push(e.to);
  }
  const targets = new Set(graph.nodes.filter((n) => n.tierZero).map((n) => n.id));
  const pairs = new Set();
  for (const s of graph.nodes.filter((n) => n.isEntryPoint)) {
    const seen = new Set([s.id]);
    const q = [s.id];
    while (q.length) {
      const u = q.shift();
      if (targets.has(u) && u !== s.id) pairs.add(`${s.id}=>${u}`);
      for (const v of adj.get(u) ?? []) if (!seen.has(v)) { seen.add(v); q.push(v); }
    }
  }
  return pairs;
}

function exhaustiveMinCut(graph) {
  const cuts = [...new Set(graph.edges.filter((e) => e.remediable && e.cutId).map((e) => e.cutId))].sort();
  if (cuts.length > 20) return { cuts: cuts.length, minCuts: null, note: 'too many cuts for exhaustive search' };
  let best = null;
  for (let mask = 0; mask < 1 << cuts.length; mask++) {
    const chosen = cuts.filter((_, i) => mask & (1 << i));
    if (best && chosen.length >= best.length) continue;
    if (reachablePairs(graph, new Set(chosen)).size === 0) best = chosen;
  }
  return { cuts: cuts.length, minCuts: best ? best.length : null, witness: best };
}

const s14 = [];
for (const sc of core.ZERO_DAY_VIRTUAL_PATCH_SCENARIOS) {
  const g = sc.graph;
  const oracle = exhaustiveMinCut(g);
  const db = new NativeRelateDriver(':memory:');
  let plan;
  try {
    await core.ingestGraphToRelate(db, g, { includeFulltext: false, deduplicateCutSpecs: true });
    plan = (await new core.RelateAttackAnalyzer(db, g).runAudit({ computeMinimalCut: true })).minimalCutPlan.map((s) => s.cutId);
  } finally {
    await db.close();
  }
  const residual = reachablePairs(g, new Set(plan)).size;
  s14.push({ id: sc.id, initialPairs: reachablePairs(g).size, remediableCuts: oracle.cuts, oracleMinCuts: oracle.minCuts,
    authoredExpectedMinCuts: sc.expectedMinCutsToZero, authoredMatchesOracle: oracle.minCuts === sc.expectedMinCutsToZero,
    shearPlanCuts: plan.length, shearResidualPairs: residual, shearOptimal: residual === 0 && plan.length === oracle.minCuts });
}

const f8 = [];
for (const t of core.generateF8TemporalTimelines()) {
  const perCommit = [];
  let materialised = [];
  for (const snap of t.snapshots) {
    // 'snapshot' commits carry full inputs; other modes carry deltas that replace files by name.
    if (snap.mode === 'snapshot' || !materialised.length) materialised = snap.inputs.map((i) => ({ ...i }));
    else for (const inp of snap.inputs ?? []) {
      const k = materialised.findIndex((m) => m.filename === inp.filename);
      if (inp.deleted) { if (k >= 0) materialised.splice(k, 1); }
      else if (k >= 0) materialised[k] = { ...inp }; else materialised.push({ ...inp });
    }
    const g = core.compileClusterGraph(`${t.id}-${snap.seq}`, materialised);
    perCommit.push({ seq: snap.seq, mode: snap.mode, pairs: [...reachablePairs(g)].sort() });
  }
  let guilty = null;
  for (let i = 1; i < perCommit.length; i++) {
    const before = new Set(perCommit[i - 1].pairs);
    if (perCommit[i].pairs.some((p) => !before.has(p))) { guilty = perCommit[i].seq; break; }
  }
  const firstExposed = perCommit.find((c) => c.pairs.length > 0)?.seq ?? null;
  // git-bisect semantics with a clean base and an exposed HEAD: the culprit of the CURRENT exposure is the last
  // clean->exposed transition. With flapping histories earlier transitions are also valid bisect answers for a
  // different (older) good/bad pair, so every transition is recorded.
  const transitions = [];
  for (let i = 1; i < perCommit.length; i++) if (perCommit[i - 1].pairs.length === 0 && perCommit[i].pairs.length > 0) transitions.push(perCommit[i].seq);
  const headExposed = perCommit.at(-1).pairs.length > 0;
  const lastTransition = headExposed ? transitions.at(-1) ?? null : null;
  f8.push({ id: t.id, faultClass: t.faultClass, commits: t.snapshots.length, modes: [...new Set(t.snapshots.map((s) => s.mode))].join(';'),
    authoredGuiltySeq: t.expectedGuiltySeq, oracleFirstNewPairSeq: guilty, oracleFirstExposedSeq: firstExposed,
    cleanToExposedTransitions: transitions.join(';'), headExposed, oracleLastTransitionSeq: lastTransition,
    authoredMatchesOracle: lastTransition === t.expectedGuiltySeq,
    authoredMatchesFirstNewPair: guilty === t.expectedGuiltySeq,
    pairsAtGuilty: perCommit.find((c) => c.seq === t.expectedGuiltySeq)?.pairs.length ?? null,
    pairsAtParent: perCommit.find((c) => c.seq === t.expectedCleanParentSeq)?.pairs.length ?? null });
}
const report = { generatedAt: new Date().toISOString(), s14, f8,
  s14Summary: { cases: s14.length, authoredMatchesOracle: s14.filter((r) => r.authoredMatchesOracle).length, shearOptimal: s14.filter((r) => r.shearOptimal).length,
    oracleMinCutDistribution: s14.reduce((m, r) => ({ ...m, [r.oracleMinCuts]: (m[r.oracleMinCuts] ?? 0) + 1 }), {}) },
  f8Summary: { timelines: f8.length, authoredMatchesOracle: f8.filter((r) => r.authoredMatchesOracle).length } };
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'fixture-oracles.json'), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify({ s14Summary: report.s14Summary, f8Summary: report.f8Summary, f8 }, null, 2));
console.table(s14);
