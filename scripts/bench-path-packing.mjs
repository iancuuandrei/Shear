// Run after building @shear/core. Optionally pass a separately built baseline
// certifyingOptimizer.js to measure both versions, alternating their run order.
import { createHash } from 'node:crypto';
import { cpus } from 'node:os';
import { performance } from 'node:perf_hooks';
import { resolve } from 'node:path';
import { readdirSync, readFileSync } from 'node:fs';
import { PRESET_CLUSTERS } from '../packages/core/dist/benchmarks/datasets.js';
import { compileClusterGraph } from '../packages/core/dist/engine/compiler.js';
import { pathToFileURL } from 'node:url';
import { solveCertifyingOptimalCut } from '../packages/core/dist/engine/certifyingOptimizer.js';
import { verifySecurityCertificate } from '../packages/core/dist/engine/verificationKernel.js';

function makeCase(width, shape) {
  const nodes = ['source', 'target', 'fork', 'join'].map(id => ({
    id, isEntryPoint: id === 'source', tierZero: id === 'target',
  }));
  const edges = [];
  const cutWeights = {};
  function arc(from, to, cutId, cost) {
    edges.push({ id: 'e' + edges.length, from, to, cutId, remediable: cost !== undefined,
      kind: 'RBAC_BIND', remediationKind: 'remove-binding', evidenceState: 'PROVEN' });
    if (cost !== undefined) cutWeights[cutId] = cost;
  }
  arc('source', 'fork', '', undefined);
  arc('join', 'target', '', undefined);
  let expected = 0;
  for (let i = 0; i < width; i++) {
    const id = 'v' + i;
    nodes.push({ id });
    const price = 1 + (i % 5) / 4;
    const coupled = shape === 'coupled labels' && i < 2;
    arc('fork', id, coupled ? 'shared' : 'a' + i, coupled ? 3 : price);
    arc(id, 'join', 'b' + i, price + 1);
    expected += price;
  }
  if (shape === 'shorter bypass') {
    arc('source', 'target', 'shortcut', 0.5);
    expected += 0.5;
  }
  if (shape === 'coupled labels') {
    // A shared removal across two otherwise independent branches competes
    // with cheaper local alternatives. A disjoint-path bound alone is insufficient.
    expected += 3 - (1 + 1.25);
  }
  if (shape === 'fractional gap') {
    const pairs = [['x', 'y'], ['y', 'z'], ['z', 'x']];
    for (const [a, b] of pairs) {
      const mid = 'gap-' + a;
      nodes.push({ id: mid });
      arc('fork', mid, a, 1);
      arc(mid, 'join', b, 1);
    }
    expected += 2;
  }
  if (shape === 'already separated') {
    edges.splice(0, 1); // remove the permanent source-to-fork edge
    expected = 0;
  }
  return { graph: { nodes, edges }, cutWeights, expected };
}

const solvers = { candidate: solveCertifyingOptimalCut };
if (process.argv[2]) {
  solvers.baseline = (await import(pathToFileURL(resolve(process.argv[2])).href)).solveCertifyingOptimalCut;
}
const names = Object.keys(solvers);
const repetitions = 7;
const results = [];
const cases = [
  ['parallel', 32], ['parallel', 256], ['parallel', 1024], ['parallel', 4096], ['parallel', 8192],
  ['shorter bypass', 128], ['coupled labels', 128], ['fractional gap', 32], ['already separated', 256],
].map(([shape, width]) => ({ shape, width, ...makeCase(width, shape) }));
for (const preset of PRESET_CLUSTERS) {
  cases.push({ shape: preset.id, graph: compileClusterGraph(preset.id, preset.inputs), batch: 20 });
}
const corpus = new URL('../benchmarks/corpora/external-conformance/kubernetes-k8s-io/', import.meta.url);
const files = readdirSync(corpus, { recursive: true }).sort()
  .filter(name => /\.(yaml|yml|tf|json)$/.test(name))
  .map(filename => ({ filename, content: readFileSync(new URL(filename, corpus), 'utf8') }));
cases.push({ shape: 'kubernetes/k8s.io', graph: compileClusterGraph('upstream', files), batch: 20,
  inputFiles: files.length });

for (const { shape, width, graph, cutWeights, expected, batch = 1, inputFiles } of cases) {
  let expectedCost = expected;
  const times = Object.fromEntries(names.map(name => [name, []]));
  for (let trial = -2; trial < repetitions; trial++) {
    for (const name of trial % 2 ? names : [...names].reverse()) {
      const start = performance.now();
      let certificate;
      for (let i = 0; i < batch; i++) {
        ({ certificate } = solvers[name](graph, { cutWeights, timeoutMs: 30000 }));
      }
      const elapsed = (performance.now() - start) / batch;
      const check = verifySecurityCertificate(graph, certificate, {
        cutWeights, requireOptimality: true, requireSeparationCertificate: true,
      });
      expectedCost ??= certificate.verifiedCost;
      if (!check.valid || !certificate.provenOptimal || certificate.verifiedCost !== expectedCost) {
        throw new Error(name + ' failed ' + shape + ': ' + JSON.stringify(check.errors));
      }
      if (trial >= 0) times[name].push(elapsed);
    }
  }
  const medianMs = {};
  for (const name of names) {
    const sorted = [...times[name]].sort((a, b) => a - b);
    medianMs[name] = Number(sorted[Math.floor(sorted.length / 2)].toFixed(3));
  }
  results.push({ shape, width, nodes: graph.nodes.length, edges: graph.edges.length,
    expectedCost, batch, inputFiles, parseCoverageComplete: graph.parseCoverage?.complete, medianMs, samplesMs: times });
}
const digest = location => createHash('sha256').update(readFileSync(location)).digest('hex');
console.log(JSON.stringify({
  node: process.version, arch: process.arch, platform: process.platform, cpu: cpus()[0].model,
  candidateModuleSHA256: digest(new URL('../packages/core/dist/engine/certifyingOptimizer.js', import.meta.url)),
  baselineModuleSHA256: process.argv[2] ? digest(resolve(process.argv[2])) : undefined,
  baselineRef: process.argv[3], repetitions, warmups: 2, results,
}, null, 2));
