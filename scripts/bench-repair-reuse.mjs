// npm run build --workspace=@shear/core && node scripts/bench-repair-reuse.mjs
import assert from 'node:assert/strict';
import { cpus } from 'node:os';
import { performance } from 'node:perf_hooks';
import { solveProtectedRepair, verifyProtectedRepair } from '../packages/core/dist/engine/protectedRepair.js';

function groupedServices(groups, perGroup) {
  const nodes = [{ id: 's', isEntryPoint: true }, { id: 't', tierZero: true }];
  const edges = [];
  const contract = { version: 1, nodes: [], edges: [], required: [], weights: {} };
  function edge(from, to, cutId = '') {
    edges.push({ id: 'e' + edges.length, from, to, cutId, remediable: Boolean(cutId),
      evidenceState: 'PROVEN', remediationKind: 'remove-binding' });
  }
  for (let g = 0; g < groups; g++) {
    const hub = 'hub:' + g;
    nodes.push({ id: hub });
    edge('s', hub);
    for (let j = 0; j < perGroup; j++) {
      const request = 'request:' + g + ':' + j;
      const resource = 'resource:' + g + ':' + j;
      contract.nodes.push(request, resource);
      contract.required.push({ from: request, to: resource });
      for (let b = 0; b < 2; b++) {
        const suffix = [g, j, b].join(':');
        const middle = 'mid:' + suffix;
        nodes.push({ id: middle });
        edge(hub, middle, 'a:' + suffix);
        edge(middle, 't', 'b:' + suffix);
        contract.weights['a:' + suffix] = 1;
        contract.weights['b:' + suffix] = 2;
        contract.edges.push({ from: request, to: resource, cutId: 'a:' + suffix });
      }
    }
  }
  return { graph: { nodes, edges }, contract };
}

const budget = { timeBudgetMs: 30000, maxSubproblems: 100000 };
const results = [];
for (const [groups, perGroup] of [[8, 1], [4, 4]]) {
  const { graph, contract } = groupedServices(groups, perGroup);
  const previous = solveProtectedRepair(graph, contract, budget);
  assert.equal(previous.cost, 3 * groups * perGroup);
  for (const changed of [false, true]) {
    const current = structuredClone(contract);
    if (changed) {
      current.weights['b:0:0:0'] = 3;
      current.weights['b:0:0:1'] = 3;
    }
    const expected = 3 * groups * perGroup + Number(changed);
    const samples = { cold: [], warm: [] };
    const stats = {};
    for (let run = -2; run < 7; run++) {
      for (const mode of run % 2 ? ['cold', 'warm'] : ['warm', 'cold']) {
        const start = performance.now();
        const result = solveProtectedRepair(graph, current, mode === 'warm' ? { ...budget, previous } : budget);
        const elapsed = performance.now() - start;
        const replay = verifyProtectedRepair(graph, current, result);
        assert.ok(replay.valid, replay.errors.join('; '));
        assert.equal(result.status, 'optimal');
        assert.equal(result.cost, expected);
        if (run >= 0) samples[mode].push(elapsed);
        stats[mode] = { represented: result.subproblems, fresh: result.subproblems - (result.reusedSubproblems ?? 0) };
      }
    }
    const median = values => +[...values].sort((a,b) => a - b)[3].toFixed(3);
    results.push({ groups, servicesPerGroup: perGroup, changedComponents: Number(changed), cost: expected,
      receiptBytes: Buffer.byteLength(JSON.stringify(previous)), states: stats,
      medianMs: { cold: median(samples.cold), warm: median(samples.warm) }, samplesMs: samples });
  }
}
console.log(JSON.stringify({ node: process.version, cpu: cpus()[0]?.model, repetitions: 7, warmups: 2,
  scope: 'Synthetic deletion models with independent factors. All timing includes in-process replay and copying of accepted cached proofs; excludes receipt file I/O and the subsequent validation check. Each fresh or reused answer is checked against its analytic optimum and independently replayed.', results }, null, 2));
