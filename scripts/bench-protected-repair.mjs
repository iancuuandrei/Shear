// Replay after building the core package: node scripts/bench-protected-repair.mjs
// These synthetic, directed deletion models measure search and contract semantics.
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { cpus } from 'node:os';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { solveCertifyingOptimalCut, solveProtectedRepair, verifyProtectedRepair } from '../packages/core/dist/index.js';
import { splitProtectedProblem } from '../packages/core/dist/engine/protectedRepairComponents.js';

const SEEDS = 256;
const FULL_SEARCH = { timeBudgetMs: 10000, maxSubproblems: 100000 };
const service = (nodes, edges, required, weights) => ({ version: 1, nodes, edges, required, weights });

function security(nodes, edges, entries = ['s'], targets = ['t']) {
  return {
    nodes: nodes.map(id => ({
      id, isEntryPoint: entries.includes(id), tierZero: targets.includes(id), metadata: {},
    })),
    edges: edges.map(([from, to, cutId, evidenceState = 'PROVEN'], i) => ({
      id: 'edge-' + i, from, to, cutId: cutId ?? '', remediable: Boolean(cutId),
      evidenceState, layer: 'rbac', remediationKind: cutId ? 'remove-binding' : 'none',
    })),
  };
}

// Deliberately independent of Shear's graph traversals, cost model and solver.
// Reachability is recomputed from raw directed edges for every edit subset.
function reachable(start, edges, disabled) {
  const adjacency = new Map();
  for (const e of edges) {
    if (e.evidenceState === 'BLOCKED') continue;
    if (e.remediable !== false && disabled.has(e.cutId)) continue;
    if (!adjacency.has(e.from)) adjacency.set(e.from, []);
    adjacency.get(e.from).push(e.to);
  }
  const work = [start];
  const seen = new Set(work);
  for (let i = 0; i < work.length; i++) {
    for (const next of adjacency.get(work[i]) ?? []) {
      if (seen.has(next)) continue;
      seen.add(next);
      work.push(next);
    }
  }
  return seen;
}

function meetsContract(graph, contract, selected) {
  const disabled = new Set(selected);
  const targets = graph.nodes.filter(n => n.tierZero);
  for (const n of graph.nodes.filter(n => n.isEntryPoint)) {
    const seen = reachable(n.id, graph.edges, disabled);
    if (targets.some(t => t.id !== n.id && seen.has(t.id))) return false;
  }
  return contract.required.every(r => reachable(r.from, contract.edges, disabled).has(r.to));
}

function catalog(graph) {
  return [...new Set(graph.edges.filter(e => e.remediable && e.evidenceState !== 'BLOCKED').map(e => e.cutId))];
}

function price(contract, selected) {
  return selected.reduce((total, id) => total + (contract.weights?.[id] ?? 1), 0);
}

function exhaustive(graph, contract) {
  const labels = catalog(graph);
  assert.ok(labels.length <= 13, 'reference enumeration capped at 13 labels');
  let optimum = Infinity;
  for (let mask = 0; mask < 2 ** labels.length; mask++) {
    const selection = labels.filter((_, i) => mask & (1 << i));
    const cost = price(contract, selection);
    if (cost < optimum && meetsContract(graph, contract, selection)) optimum = cost;
  }
  return optimum;
}

function validateResult(result, graph, contract, expected, allowBudget = false) {
  const replay = verifyProtectedRepair(graph, contract, result);
  assert.ok(replay.valid, replay.errors.join(', '));
  assert.ok(['optimal', 'budget', 'infeasible'].includes(result.status), JSON.stringify(result));
  if (!allowBudget) assert.equal(result.status, expected === Infinity ? 'infeasible' : 'optimal');
  if (result.status === 'optimal') assert.equal(result.cost, expected);
  if (result.status === 'infeasible') assert.equal(expected, Infinity);
  assert.ok(result.lowerBound >= 0 && result.lowerBound <= expected);
  if (result.selectedCutIds === null) {
    assert.equal(result.cost, null);
    assert.notEqual(result.status, 'optimal');
    return;
  }
  const selected = result.selectedCutIds;
  assert.equal(new Set(selected).size, selected.length);
  assert.ok(selected.every(id => catalog(graph).includes(id)));
  assert.equal(price(contract, selected), result.cost);
  assert.ok(meetsContract(graph, contract, selected), 'returned plan violates the graph contract');
  assert.ok(result.cost >= expected);
}

function makeRandom(seed) {
  let state = seed;
  return max => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 2 ** 32) * max);
  };
}

function randomCase(seed) {
  const draw = makeRandom(seed);
  const nodes = ['s', 's2', 'x', 'y', 'z', 't', 't2'];
  const labels = Array.from({ length: 3 + seed % 7 }, (_, i) => 'edit-' + i);
  const edgeList = labels.map((label, i) => [nodes[2 + i % 3], 't', label]);
  edgeList.push(['s', 'x', labels[draw(labels.length)]]);
  for (let i = 0; i < 6 + seed % 13; i++) {
    const from = draw(nodes.length);
    const to = (from + 1 + draw(nodes.length - 1)) % nodes.length;
    const state = ['PROVEN', 'PROVEN', 'POSSIBLE', 'UNKNOWN', 'BLOCKED'][draw(5)];
    edgeList.push([nodes[from], nodes[to], draw(6) ? labels[draw(labels.length)] : null, state]);
  }
  const graph = security(nodes, edgeList, seed % 2 ? ['s', 's2'] : ['s'], seed % 3 ? ['t'] : ['t', 't2']);
  const svcNodes = ['deploy', 'backup', 'reader', 'replay', 'worker'];
  const svcEdges = [];
  for (let i = 0; i < 3 + seed % 12; i++) {
    const from = draw(svcNodes.length);
    const to = (from + 1 + draw(svcNodes.length - 1)) % svcNodes.length;
    const edge = { from: svcNodes[from], to: svcNodes[to] };
    if (draw(5)) edge.cutId = labels[draw(labels.length)];
    if (!svcEdges.some(e => e.from === edge.from && e.to === edge.to && e.cutId === edge.cutId)) svcEdges.push(edge);
  }
  const required = [];
  if (seed % 4) required.push({ from: 'deploy', to: 'worker' });
  if (seed % 4 > 1) required.push({ from: 'backup', to: 'reader' });
  if (seed % 5 === 0) svcEdges.push({ from: 'deploy', to: 'worker', cutId: labels[0] });
  const uniqueEdges = [...new Map(svcEdges.map(e => [JSON.stringify(e), e])).values()];
  const weights = Object.fromEntries(labels.filter(() => draw(3)).map(l => [l, 1 + draw(7)]));
  return { graph, contract: service(svcNodes, uniqueEdges, required, weights) };
}

// Every forbidden branch requires either edit a_i at cost 1 or b_i at cost 2.
// A required service can use any of the parallel a_i routes; at least one must
// survive. These facts give the independent lower bound width+1. Replacing
// any one a_i by b_i meets it and supplies a constructive upper bound.
function parallelChoices(width) {
  const nodes = ['s', 't'];
  const attack = [];
  const alternatives = [];
  const weights = {};
  for (let i = 0; i < width; i++) {
    const mid = 'v' + i;
    nodes.push(mid);
    attack.push(['s', mid, 'a' + i], [mid, 't', 'b' + i]);
    alternatives.push({ from: 'jobs', to: 'store', cutId: 'a' + i });
    weights['a' + i] = 1;
    weights['b' + i] = 2;
  }
  return {
    graph: security(nodes, attack),
    contract: service(['jobs', 'store'], alternatives, [{ from: 'jobs', to: 'store' }], weights),
  };
}

function compareSmall(graph, contract, expected = exhaustive(graph, contract)) {
  const result = solveProtectedRepair(graph, contract, FULL_SEARCH);
  validateResult(result, graph, contract, expected);
  return result.status;
}

function compareMedium(width) {
  const { graph, contract } = parallelChoices(width);
  const oldStart = performance.now();
  const securityOnly = solveCertifyingOptimalCut(graph, {
    objective: 'min-cost', projectionMode: 'upper', cutWeights: contract.weights, timeBudgetMs: 10000,
  });
  const oldMs = performance.now() - oldStart;
  assert.equal(securityOnly.certificate.provenOptimal, true, 'security-only optimum not closed');
  assert.equal(price(contract, securityOnly.selectedCutIds), width);
  assert.equal(meetsContract(graph, contract, securityOnly.selectedCutIds), false);
  const elapsed = [];
  const verifyElapsed = [];
  let receiptBytes;
  for (let run = 0; run < 5; run++) {
    const start = performance.now();
    const joint = solveProtectedRepair(graph, contract, FULL_SEARCH);
    elapsed.push(performance.now() - start);
    const verifyStart = performance.now();
    assert.ok(verifyProtectedRepair(graph, contract, joint).valid);
    verifyElapsed.push(performance.now() - verifyStart);
    receiptBytes = Buffer.byteLength(JSON.stringify(joint));
    validateResult(joint, graph, contract, width + 1);
  }
  elapsed.sort((a, b) => a - b);
  verifyElapsed.sort((a, b) => a - b);
  return {
    labels: 2 * width, securityEdges: graph.edges.length, serviceRoutes: width,
    securityOnlySameBuild: { cost: width, meetsContract: false, elapsedMs: +oldMs.toFixed(3) },
    protectedRepair: {
      cost: width + 1, meetsContract: true, medianMs: +elapsed[2].toFixed(3),
      medianVerificationMs: +verifyElapsed[2].toFixed(3), receiptBytes, runs: elapsed.length,
    },
  };
}

// Each independent two-branch component costs 3. Without decomposition the
// solver may enumerate alternative ways to preserve every component, even
// after it has found the true global optimum.
function independentCase(count) {
  const width = count * 2;
  const { graph, contract } = parallelChoices(width);
  contract.nodes = [];
  contract.edges = [];
  contract.required = [];
  for (let group = 0; group < count; group++) {
    const from = 'job' + group;
    const to = 'store' + group;
    contract.nodes.push(from, to);
    contract.required.push({ from, to });
    for (let branch = 0; branch < 2; branch++) {
      contract.edges.push({ from, to, cutId: 'a' + (2 * group + branch) });
    }
  }
  return { graph, contract };
}

function independentGroups(count) {
  const { graph, contract } = independentCase(count);
  const optimum = 3 * count;
  const measure = decompose => {
    const start = performance.now();
    const result = solveProtectedRepair(graph, contract, { timeBudgetMs: 1500, maxSubproblems: 256, decompose });
    const elapsedMs = performance.now() - start;
    validateResult(result, graph, contract, optimum, true);
    if (decompose) assert.equal(result.status, 'optimal', 'factorization should close this separable fixture');
    return {
      cost: result.cost, lowerBound: result.lowerBound, status: result.status, subproblems: result.subproblems,
      elapsedMs: +elapsedMs.toFixed(3), receiptBytes: Buffer.byteLength(JSON.stringify(result)),
    };
  };
  return { services: count, labels: 4 * count, optimum, monolithic: measure(false), factorized: measure(true) };
}

function validateDecomposition() {
  let checked = 0;
  for (let seed = 0; seed < 36; seed++) {
    const { graph, contract } = independentCase(3);
    const draw = makeRandom(seed + 900);
    for (const name of Object.keys(contract.weights)) contract.weights[name] = 1 + draw(6);
    switch (seed % 6) {
      case 0: break;
      case 1: contract.edges[0].cutId = 'a2'; break;
      case 2: contract.required.push({ from: 'job0', to: 'store1' }); break;
      case 3: graph.edges.push({
        ...graph.edges[0], id: 'bridge', from: 'v0', to: 'v2', remediable: false, cutId: '',
      }); break;
      case 4: graph.edges.push({
        ...graph.edges[0], id: 'couple', from: 's', to: 'v0', cutId: 'b2',
      }); break;
      case 5: graph.edges.push({
        ...graph.edges[0], id: 'permanent', from: 's', to: 't', remediable: false, cutId: '',
      }); break;
    }
    const parts = splitProtectedProblem(graph, contract);
    assert.ok(parts.length >= 2);
    const labels = parts.flatMap(part => catalog(part.graph));
    assert.equal(new Set(labels).size, labels.length, 'shared edit crossed a decomposition');
    const total = parts.reduce((s, p) => s + exhaustive(p.graph, p.contract), 0);
    assert.equal(total, exhaustive(graph, contract), 'component cost mismatch on seed ' + seed);
    compareSmall(graph, contract, total);
    checked++;
  }
  const { graph, contract } = independentCase(2);
  graph.edges.push({ ...graph.edges[0], id: 'return', from: 'v1', to: 's' });
  assert.deepEqual(splitProtectedProblem(graph, contract), []);
  return checked;
}

// Independent clauses become directed paths (forbidden access) and parallel
// alternatives (service access). Even-numbered edits give a feasible plan;
// the generation process does not supply an optimal solution to either solver.
function coupledCase(seed, count) {
  const draw = makeRandom(seed);
  const labels = Array.from({ length: count }, (_, i) => 'c' + i);
  const weights = Object.fromEntries(labels.map(l => [l, 1 + draw(5)]));
  function group(forced, size) {
    const indices = new Set([forced]);
    while (indices.size < size) indices.add(draw(count));
    return [...indices].map(i => labels[i]);
  }
  const graphNodes = ['s', 't'];
  const attack = [];
  for (let i = 0; i < count * 2; i++) {
    // Seed clauses cover the complete edit catalog; later clauses introduce coupling.
    const clause = i < count
      ? [labels[i], labels[(i + 1) % count]]
      : group(2 * draw(count / 2), 2 + draw(3));
    let from = 's';
    clause.forEach((label, j) => {
      const to = j === clause.length - 1 ? 't' : 'v' + i + '-' + j;
      if (to !== 't') graphNodes.push(to);
      attack.push([from, to, label]);
      from = to;
    });
  }
  const svcNodes = [], svcEdges = [], required = [];
  for (let i = 0; i < count; i++) {
    const from = 'service-' + i;
    const to = 'dependency-' + i;
    svcNodes.push(from, to);
    required.push({ from, to });
    const alternatives = group(2 * draw(count / 2) + 1, 2 + draw(2));
    for (const cutId of alternatives) svcEdges.push({ from, to, cutId });
  }
  return { graph: security(graphNodes, attack), contract: service(svcNodes, svcEdges, required, weights) };
}

function compareMip() {
  const fixtures = [12, 18, 24, 30].flatMap(count =>
    [7, 91].map(seed => ({ seed, count, ...coupledCase(seed, count) })));
  const helper = fileURLToPath(new URL('./protected-repair-mip-oracle.py', import.meta.url));
  const oracle = JSON.parse(execFileSync('python3', [helper], {
    input: JSON.stringify(fixtures), encoding: 'utf8', timeout: 300000,
  }));
  const results = fixtures.map(({ seed, count, graph, contract }, i) => {
    const reference = oracle.results[i];
    assert.equal(reference.status, 'optimal', 'independent solver did not close the reference gap');
    assert.ok(meetsContract(graph, contract, reference.selected));
    assert.equal(price(contract, reference.selected), reference.cost);
    if (count <= 13) assert.equal(exhaustive(graph, contract), reference.cost);
    const start = performance.now();
    const candidate = solveProtectedRepair(graph, contract, { ...FULL_SEARCH, timeBudgetMs: 1500 });
    const elapsedMs = performance.now() - start;
    validateResult(candidate, graph, contract, reference.cost, true);
    return {
      seed, labels: count, optimum: reference.cost, referenceMs: reference.solveMs,
      shearStatus: candidate.status, shearLowerBound: candidate.lowerBound,
      shearCost: candidate.cost, shearMs: +elapsedMs.toFixed(3),
    };
  });
  return { scipy: oracle.scipy, shearBudgetMs: 1500, instances: results };
}

const noServices = service([], [], [], {});
const unknown = security(['s', 't'], [['s', 't', 'narrow', 'UNKNOWN']]);
compareSmall(unknown, noServices, 1);
compareSmall(security(['s', 't'], [['s', 't', null, 'BLOCKED']]), noServices, 0);
compareSmall(security(['s', 't'], [['s', 't', null]]), noServices, Infinity);
const missingRoute = service(['service', 'store'], [], [{ from: 'service', to: 'store' }], {});
compareSmall(unknown, missingRoute, Infinity);
const tied = parallelChoices(3);
compareSmall(tied.graph, tied.contract, 4);
const constrained = solveProtectedRepair(tied.graph, tied.contract, { maxSubproblems: 1, timeBudgetMs: 10000 });
validateResult(constrained, tied.graph, tied.contract, 4, true);
const zeroTime = solveProtectedRepair(tied.graph, tied.contract, { timeBudgetMs: 0 });
validateResult(zeroTime, tied.graph, tied.contract, 4, true);
assert.equal(zeroTime.status, 'budget');
const receipt = solveProtectedRepair(tied.graph, tied.contract, FULL_SEARCH);
assert.equal(verifyProtectedRepair(tied.graph, tied.contract, { ...receipt, cost: 3 }).valid, false);
const changedCost = { ...tied.contract, weights: { ...tied.contract.weights, b0: 5 } };
assert.equal(verifyProtectedRepair(tied.graph, changedCost, receipt).valid, false);
assert.throws(() => solveProtectedRepair(unknown, { ...noServices, nodes: ['dup', 'dup'] }, FULL_SEARCH));

const small = { optimal: 0, infeasible: 0 };
const start = performance.now();
for (let seed = 1; seed <= SEEDS; seed++) {
  const { graph, contract } = randomCase(seed);
  try {
    small[compareSmall(graph, contract)]++;
  } catch (e) {
    throw new Error('differential mismatch on seed ' + seed, { cause: e });
  }
}
const smallMs = performance.now() - start;
const medium = [8, 16, 32].map(compareMedium);
console.log(JSON.stringify({
  suite: 'protected-repair-reference-v1',
  scope: 'Synthetic static deletion models. Security uses the upper projection. Service edges are declared guaranteed.',
  baseline: 'Security-only solve uses the same build and edit weights. It has no service constraints. Timings compare different tasks.',
  validation: 'Every joint result is independently replayed. Selected labels are also checked by a separate BFS and integer cost sum.',
  timing: 'Node times use one process. The parallel-choice joint solve and replay are medians of five runs. Other per-instance timings are single observations. MIP timings exclude Python startup and model construction.',
  node: process.version, cpu: cpus()[0]?.model,
  seededExhaustive: { seeds: [1, SEEDS], ...small, elapsedMsIncludingOracle: +smallMs.toFixed(3) },
  decompositionExhaustiveCases: validateDecomposition(),
  boundedSearch: { maxSubproblems: 1, status: constrained.status, lowerBound: constrained.lowerBound, cost: constrained.cost },
  parallelChoiceFamily: medium,
  independentServices: {
    maxSubproblems: 256, timeBudgetMs: 1500, cases: [3, 6, 10, 16, 64].map(independentGroups),
  },
  ...(process.argv.includes('--mip') ? { independentMip: compareMip() } : {}),
}, null, 2));
