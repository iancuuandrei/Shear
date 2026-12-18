#!/usr/bin/env node
// DEF-DOM-01 validation report: counts invariant violations of computeAttackDominators against the independent
// bridge oracle over (a) the minimal counterexample, (b) 6,250 exhaustively enumerated mixed-remediability
// multigraphs, (c) 2,000 random generic digraphs. Run once per engine build:
//   node def-dom-01-validation.mjs --label pre-fix   (engine compiled from the HEAD version of dominators.ts)
//   node def-dom-01-validation.mjs --label post-fix  (current engine)
// Each run writes def-dom-01/<label>.json; the post-fix run also merges both into def-dom-01-validation.json.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { makeChecker, enumerate, LAYOUTS, randomCase, minimalCounterexample } from './def-dom-01-oracle.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const OUT = path.join(ROOT, 'benchmarks/results/complete-audit/def-dom-01');
const label = process.argv[process.argv.indexOf('--label') + 1];
if (!['pre-fix', 'post-fix'].includes(label)) throw new Error('--label pre-fix|post-fix');
const core = await import(pathToFileURL(path.join(ROOT, 'packages/core/dist/index.js')).href);
const check = makeChecker(core);
const src = fs.readFileSync(path.join(ROOT, 'packages/core/src/engine/dominators.ts'));

const tally = { graphs: 0, violatingGraphs: 0, byKind: {} };
const examples = [];
function run(g, tag) {
  tally.graphs++;
  const p = check(g);
  if (p.length) {
    tally.violatingGraphs++;
    for (const msg of p) { const k = msg.split(':')[0].split(' ')[0]; tally.byKind[k] = (tally.byKind[k] ?? 0) + 1; }
    if (examples.length < 5) examples.push({ tag, problems: p, edges: g.edges.map((e) => [e.from, e.to, e.cutId, e.remediable]) });
  }
}
const sections = {};
for (const [name, fn] of [
  ['minimal', () => run(minimalCounterexample(), 'minimal')],
  ['exhaustive-parallel', () => { for (const edges of enumerate(LAYOUTS.parallel.slots)) run({ nodes: LAYOUTS.parallel.nodes(), edges }, 'parallel'); }],
  ['exhaustive-diamond', () => { for (const edges of enumerate(LAYOUTS.diamond.slots)) run({ nodes: LAYOUTS.diamond.nodes(), edges }, 'diamond'); }],
  ['random', () => { for (let s = 1; s <= 2000; s++) run(randomCase(s), `seed-${s * 7919}`); }],
]) {
  const before = { ...tally };
  fn();
  sections[name] = { graphs: tally.graphs - before.graphs, violatingGraphs: tally.violatingGraphs - before.violatingGraphs };
}
const record = { label, generatedAt: new Date().toISOString(), dominatorsTsSha256: crypto.createHash('sha256').update(src).digest('hex'),
  sections, totals: tally, firstExamples: examples };
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, `${label}.json`), JSON.stringify(record, null, 2) + '\n');
console.log(JSON.stringify({ label, sections, totals: tally }, null, 2));
if (label === 'post-fix') {
  const pre = JSON.parse(fs.readFileSync(path.join(OUT, 'pre-fix.json'), 'utf8'));
  const merged = {
    defect: 'DEF-DOM-01',
    invariant: 'For every certified bridge c and every pair it claims to dominate, applying c (removing exactly the edges with cutId c and remediable !== false) disconnects the pair; exactSingleCutPairCounts[c] equals the number of active pairs disconnected by applying c.',
    exhaustiveGraphs: sections['exhaustive-parallel'].graphs + sections['exhaustive-diamond'].graphs,
    randomGraphs: sections.random.graphs,
    preFix: { dominatorsTsSha256: pre.dominatorsTsSha256, sections: pre.sections, violations: pre.totals.violatingGraphs, byKind: pre.totals.byKind },
    postFix: { dominatorsTsSha256: record.dominatorsTsSha256, sections, violations: tally.violatingGraphs, byKind: tally.byKind },
  };
  fs.writeFileSync(path.join(OUT, 'def-dom-01-validation.json'), JSON.stringify(merged, null, 2) + '\n');
}
