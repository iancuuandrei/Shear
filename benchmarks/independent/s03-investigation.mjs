#!/usr/bin/env node
// S03 (Kubernetes Goat) residual-exposure root cause.
//
// The archived suite reports 6 paths and 14.3% residual exposure; the reconstructed fresh run reports 33.3%
// (2 of 6 entry->TierZero pairs) after a 20-step plan. Question: is the residual an algorithmic failure
// (a feasible complete cut was missed) or a property of the graph (some pairs are connected by paths that contain
// no remediable edge, so no plan can disconnect them)?
// Independent computation: plain BFS over the compiled graph (edges with evidenceState BLOCKED excluded), entries
// and targets taken from the engine's own initial path set so that only the cut question is tested.
//   unavoidable(pair) <=> target reachable from entry using only NON-remediable edges.
//   minimumAchievableResidual = #unavoidable pairs (cutting every remediable cut is always allowed).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const core = await import(pathToFileURL(path.join(ROOT, 'packages/core/dist/index.js')).href);
const { NativeRelateDriver } = await import(pathToFileURL(path.join(ROOT, 'packages/cli/dist/driver.js')).href);
const OUT = path.join(process.env.SHEAR_AUDIT_OUT ?? path.join(ROOT, 'benchmarks', 'results', 'complete-audit'), 's03');

const goatDir = path.join(ROOT, 'benchmarks/corpora/kubernetes-goat');
const files = fs.readdirSync(goatDir, { recursive: true })
  .filter((f) => fs.statSync(path.join(goatDir, f)).isFile() && /\.ya?ml$/i.test(f)).sort()
  .map((f) => ({ filename: f.replaceAll('\\', '/'), content: fs.readFileSync(path.join(goatDir, f), 'utf8') }));

function reach(edges, from, allow) {
  const adj = new Map();
  for (const e of edges) {
    if (e.evidenceState === 'BLOCKED' || !allow(e)) continue;
    (adj.get(e.from) ?? adj.set(e.from, []).get(e.from)).push(e);
  }
  const seen = new Set([from]);
  const q = [from];
  while (q.length) {
    const u = q.shift();
    for (const e of adj.get(u) ?? []) if (!seen.has(e.to)) { seen.add(e.to); q.push(e.to); }
  }
  return seen;
}

const g = core.compileClusterGraph('k8s-goat', files);
const db = new NativeRelateDriver(':memory:');
let pre;
const objectives = {};
try {
  await core.ingestGraphToRelate(db, g, { includeFulltext: false, deduplicateCutSpecs: true });
  pre = await new core.RelateAttackAnalyzer(db, g).runAudit({ computeMinimalCut: true });
  objectives.default = { planSteps: pre.minimalCutPlan.length, planFeasibility: pre.planFeasibility,
    lastStepExposurePct: pre.minimalCutPlan.at(-1)?.exposurePctAfter ?? null, initialExposurePct: pre.summary.tierZeroExposurePct,
    exposureDenominator: `totalEntries=${pre.summary.totalEntries}` };
  for (const objective of ['min-cost', 'triage']) {
    const r = await new core.RelateAttackAnalyzer(db, g).runAudit({ computeMinimalCut: true, objective });
    objectives[objective] = { planSteps: r.minimalCutPlan.length, planFeasibility: r.planFeasibility };
  }
} finally {
  await db.close();
}
const pairs = [...new Set(pre.paths.map((p) => `${p.entryId}=>${p.targetId}`))].sort();
const plan = pre.minimalCutPlan.map((s) => s.cutId);
const planSet = new Set(plan);
const rows = pairs.map((key) => {
  const [entry, target] = key.split('=>');
  const unavoidable = reach(g.edges, entry, (e) => !e.remediable || !e.cutId).has(target);
  const afterPlan = reach(g.edges, entry, (e) => !(e.remediable && planSet.has(e.cutId))).has(target);
  const anyPath = reach(g.edges, entry, () => true).has(target);
  return { pair: key, independentReachableBeforeCuts: anyPath, unavoidableViaNonRemediableEdges: unavoidable, remainsAfterShearPlan: afterPlan };
});
const report = {
  generatedAt: new Date().toISOString(),
  files: files.length, nodes: g.nodes.length, edges: g.edges.length,
  remediableEdges: g.edges.filter((e) => e.remediable).length,
  initialPairs: pairs.length,
  shearPlanSteps: plan.length,
  remainingAfterShearPlan: rows.filter((r) => r.remainsAfterShearPlan).length,
  minimumAchievableResidual: rows.filter((r) => r.unavoidableViaNonRemediableEdges).length,
  shearAchievesMinimumResidual: rows.filter((r) => r.remainsAfterShearPlan).length === rows.filter((r) => r.unavoidableViaNonRemediableEdges).length,
  everyRemainingPairIsUnavoidable: rows.filter((r) => r.remainsAfterShearPlan).every((r) => r.unavoidableViaNonRemediableEdges),
  allEnginePairsIndependentlyReachable: rows.every((r) => r.independentReachableBeforeCuts),
  engineObjectives: objectives,
  rootCause: 'Fixed greedy step budget (cypher/engine.ts MAX_STEPS = 20 for the default Safe-CELF plan; parallelSafeCelf maxSteps default 25 for cost-aware objectives) with per-mount cut granularity. The engine itself reports stopReason=budget-limited and residualReachablePairs; zero residual is feasible by independent BFS. The archived 14.3% and the reconstructed 33.3% describe the same 2 residual pairs over different denominators (14 entries vs 6 initially exposed pairs).',
  cutCountOptimality: 'not established (multicut with shared cutIds; exhaustive search infeasible at this size)',
  rows,
};
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 's03-investigation.json'), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report, null, 2));
