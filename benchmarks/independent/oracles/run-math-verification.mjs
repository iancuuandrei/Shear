#!/usr/bin/env node
// Runs every independent mathematical check and writes machine-readable results to
// benchmarks/results/complete-audit/math/. Never touches archived evidence.
// Usage: node benchmarks/independent/oracles/run-math-verification.mjs [--scale=1]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { allProperties, pAnalyzer, knownBridgeDefectRepro, KNOWN_DEFECT_CLASS } from './math-properties.mjs';
import { nativeWasmEquivalence } from './native-wasm-equivalence.mjs';
import { f7b, f7c, f9 } from './f7-f9-independent.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
// SHEAR_MATH_OUT lets a re-run write elsewhere so the recorded audit evidence in complete-audit/math stays intact.
const outArg = process.argv.indexOf('--out');
const OUT = outArg > 0 ? path.resolve(process.argv[outArg + 1]) : process.env.SHEAR_MATH_OUT ? path.resolve(process.env.SHEAR_MATH_OUT) : path.join(ROOT, 'benchmarks', 'results', 'complete-audit', 'math');
const CE = path.join(OUT, 'counterexamples');
const scale = Number((process.argv.find((a) => a.startsWith('--scale=')) ?? '--scale=1').split('=')[1]);
fs.mkdirSync(CE, { recursive: true });

const t0 = Date.now();
const props = [...allProperties(scale), ...(await pAnalyzer(Math.max(10, Math.round(60 * scale))))];
const repro = knownBridgeDefectRepro();
const wasm = await nativeWasmEquivalence({ instances: Math.max(10, Math.round(40 * scale)) });
const f7bRes = await f7b();
const f7cRes = f7c();
const f9Res = await f9();

const rows = props.map((p) => {
  const files = p.counterexamples.map((c, i) => {
    const f = path.join(CE, `${p.id}-${i + 1}.json`);
    fs.writeFileSync(f, JSON.stringify(c, null, 2) + '\n');
    return path.relative(ROOT, f).replace(/\\/g, '/');
  });
  const classes = p.failureClasses ?? {};
  const allKnown = p.failures > 0 && Object.keys(classes).length > 0 && Object.keys(classes).every((k) => k === KNOWN_DEFECT_CLASS)
    && Object.values(classes).reduce((a, b) => a + b, 0) === p.failures;
  return { id: p.id, sut: p.sut, oracle: p.oracle, instances: p.instances, passes: p.passes, failures: p.failures,
    verdict: p.failures === 0 ? 'pass' : allKnown ? 'fail-known-engine-defect' : 'fail-unclassified',
    failureClasses: classes, counterexampleFiles: files, notes: p.notes, proves: p.proves, doesNotProve: p.doesNotProve,
    extra: Object.fromEntries(Object.entries(p).filter(([k]) => ['definitionalDifference', 'heuristicGap', 'optimality', 'gaps', 'exactValueMismatches', 'exactMismatchExamples'].includes(k))) };
});
fs.writeFileSync(path.join(CE, 'known-bridge-defect-minimal.json'), JSON.stringify(repro, null, 2) + '\n');

const report = {
  generatedAt: new Date().toISOString(), node: process.version, scale, runtimeMs: Date.now() - t0,
  independence: 'Oracles in benchmarks/independent/oracles/graph-oracles.mjs import nothing from @shear/core; @shear/core is only the system under test. Exceptions are declared per check (guards from extractLatentGuards are input data; F7b SUT plan uses core telemetry parsing).',
  finiteScope: 'All results are agreement on finite generated instances (plus exhaustive enumeration of all 4,096 4-vertex digraphs for dominators). They are evidence, not a proof of correctness for all graphs.',
  properties: rows,
  knownEngineDefects: [{
    id: 'DEF-DOM-01', component: 'packages/core/src/engine/dominators.ts computeAttackDominators (certifiedBridges, exactSingleCutPairCounts)',
    description: 'Edge-split post-dominance is tested over ALL edges carrying a cutId, including permanent (remediable=false) edges. A permanent edge can never be removed (isEdgeRemovedByCuts), so a cut whose only dominating edge is permanent is certified as a guaranteed zero-detour bridge and given an "exact" broken-pair count although applying it breaks nothing.',
    minimalReproduction: path.relative(ROOT, path.join(CE, 'known-bridge-defect-minimal.json')).replace(/\\/g, '/'),
    reproduces: repro.defectReproduces,
    triggerCondition: 'A cutId shared by a permanent and a remediable edge. Observed 0 times in 54 compiled graphs checked (F7 topologies, F9 scenarios, BadPods 128-file and CNCF 36-file compilations), so it is latent for the benchmarked inputs.',
    classification: 'genuine engine defect (self-inconsistent with the engine\'s own reachability)',
  }],
  nativeWasm: wasm,
  f7b: f7bRes.summary, f7c: f7cRes.summary, f9: f9Res.summary,
};
fs.writeFileSync(path.join(OUT, 'math-verification.json'), JSON.stringify(report, null, 2) + '\n');
fs.writeFileSync(path.join(OUT, 'f7-f9-independent.json'), JSON.stringify({ generatedAt: report.generatedAt, f7b: f7bRes, f7c: f7cRes, f9: f9Res }, null, 2) + '\n');
fs.writeFileSync(path.join(OUT, 'native-wasm-equivalence.json'), JSON.stringify(wasm, null, 2) + '\n');
const esc = (v) => { const s = String(v ?? ''); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
const cols = ['id', 'sut', 'oracle', 'instances', 'passes', 'failures', 'verdict', 'failureClasses', 'counterexampleFiles', 'proves', 'doesNotProve', 'notes'];
fs.writeFileSync(path.join(OUT, 'math-verification.csv'), [cols.join(','), ...rows.map((r) => cols.map((c) => esc(typeof r[c] === 'object' ? JSON.stringify(r[c]) : r[c])).join(','))].join('\n') + '\n');
console.table(rows.map((r) => ({ id: r.id, instances: r.instances, pass: r.passes, fail: r.failures, verdict: r.verdict })));
console.log(JSON.stringify({ f7b: f7bRes.summary, f7c: f7cRes.summary, f9: f9Res.summary, wasm: wasm.dimensions, runtimeMs: report.runtimeMs }, null, 1));
if (rows.some((r) => r.verdict === 'fail-unclassified')) process.exitCode = 1;
