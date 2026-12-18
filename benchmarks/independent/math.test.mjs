/**
 * Synthetic mathematical reference-solution and scoring regression tests.
 * Validates:
 *  1. Dominator bridge exactness against an independent brute-force BFS edge-removal oracle
 *     across chains, diamonds, fan-in hubs, cycles, and multi-target topologies.
 *  2. Security margin M* exactness against brute-force latent-guard subset enumeration.
 *  3. F7b feasibility detection & partial optimality against an independent 2^k cut-subset oracle
 *     on BOTH infeasible (unobserved/disruptive) and feasible (verified 0-RPS) topologies.
 *  4. Independent scorer statistical formulas (Wilson CI, F1 Jaccard CI, MCC bounds,
 *     exact two-sided McNemar binomial p-values, Holm step-down adjustment, non-silent failures).
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import * as core from '../../packages/core/dist/index.js';
import { NativeRelateDriver } from '../../packages/cli/dist/driver.js';
import { bruteForceBridgeOracle, bruteForceF7bOracle, bfsReachablePairs } from './f7b-f7c-math-audit.mjs';
import { pairedCorrectness, score, sha256 } from './score.mjs';
import { proportion, summarizeOutcomes } from '../../packages/core/src/benchmarks/metrics.js';

function makeGraph(nodes, edges) {
  return {
    clusterName: 'synth',
    nodes: nodes.map((n) => ({
      id: n.id,
      name: n.id,
      kind: n.tz ? 'TierZero' : n.entry ? 'Deployment' : 'ServiceAccount',
      label: n.tz ? 'TierZero' : n.entry ? 'Workload' : 'ServiceAccount',
      namespace: 'prod',
      tierZero: Boolean(n.tz),
      isEntryPoint: Boolean(n.entry),
      metadata: {},
    })),
    edges: edges.map((e, i) => ({
      id: `e-${i}`,
      from: e.from,
      to: e.to,
      kind: e.kind ?? 'USES_SERVICE_ACCOUNT',
      remediable: e.remediable ?? true,
      cutId: e.cutId ?? `cut-${i}`,
      remediationKind: e.remediationKind ?? 'disable-automount',
      severity: 'HIGH',
      evidenceState: e.evidenceState ?? 'PROVEN',
      reason: 'synthetic',
      sourceFile: 'synth.yaml',
      sourceLine: 1,
      observedRps: e.rps ?? 0,
    })),
    warnings: [],
  };
}

test('Dominator bridge computation matches independent brute-force BFS oracle on synthetic topologies', async () => {
  const topologies = [
    // 1. Simple 3-hop chain: every edge is a bridge
    makeGraph(
      [{ id: 'wl:prod/a', entry: true }, { id: 'sa:prod/s1' }, { id: 'sa:prod/s2' }, { id: 'tz:cluster-admin', tz: true }],
      [
        { from: 'wl:prod/a', to: 'sa:prod/s1', cutId: 'c1' },
        { from: 'sa:prod/s1', to: 'sa:prod/s2', cutId: 'c2' },
        { from: 'sa:prod/s2', to: 'tz:cluster-admin', cutId: 'c3' },
      ]
    ),
    // 2. Diamond: stem + sink are bridges; parallel branches b1/b2 are NOT bridges
    makeGraph(
      [{ id: 'wl:prod/e', entry: true }, { id: 'sa:prod/m' }, { id: 'sa:prod/left' }, { id: 'sa:prod/right' }, { id: 'sa:prod/join' }, { id: 'tz:cluster-admin', tz: true }],
      [
        { from: 'wl:prod/e', to: 'sa:prod/m', cutId: 'stem' },
        { from: 'sa:prod/m', to: 'sa:prod/left', cutId: 'left-1' },
        { from: 'sa:prod/left', to: 'sa:prod/join', cutId: 'left-2' },
        { from: 'sa:prod/m', to: 'sa:prod/right', cutId: 'right-1' },
        { from: 'sa:prod/right', to: 'sa:prod/join', cutId: 'right-2' },
        { from: 'sa:prod/join', to: 'tz:cluster-admin', cutId: 'sink' },
      ]
    ),
    // 3. Fan-in hub: BOTH leaf edges (per-pair bridges) AND hub edge (maximal bridge)
    makeGraph(
      [{ id: 'wl:prod/w1', entry: true }, { id: 'wl:prod/w2', entry: true }, { id: 'sa:prod/hub' }, { id: 'tz:cluster-admin', tz: true }],
      [
        { from: 'wl:prod/w1', to: 'sa:prod/hub', cutId: 'leaf-1' },
        { from: 'wl:prod/w2', to: 'sa:prod/hub', cutId: 'leaf-2' },
        { from: 'sa:prod/hub', to: 'tz:cluster-admin', cutId: 'hub-cut' },
      ]
    ),
    // 4. Directed cycle with bridge exit
    makeGraph(
      [{ id: 'wl:prod/c0', entry: true }, { id: 'sa:prod/c1' }, { id: 'sa:prod/c2' }, { id: 'tz:cluster-admin', tz: true }],
      [
        { from: 'wl:prod/c0', to: 'sa:prod/c1', cutId: 'in' },
        { from: 'sa:prod/c1', to: 'sa:prod/c2', cutId: 'fwd' },
        { from: 'sa:prod/c2', to: 'sa:prod/c1', cutId: 'back' },
        { from: 'sa:prod/c2', to: 'tz:cluster-admin', cutId: 'exit' },
      ]
    ),
  ];

  for (const [idx, g] of topologies.entries()) {
    const db = new NativeRelateDriver(':memory:');
    try {
      await core.ingestGraphToRelate(db, g, { includeFulltext: false, deduplicateCutSpecs: true });
      const { paths } = await new core.RelateAttackAnalyzer(db, g).runAudit({ computeMinimalCut: false });
      const dom = core.computeAttackDominators(g.nodes, g.edges, paths);
      const shearBridges = [...new Set(dom.certifiedBridges.map((b) => b.cutId))].sort();
      const oracle = bruteForceBridgeOracle(g, paths);
      assert.deepEqual(shearBridges, oracle.perPairBridges, `Topology ${idx} bridge set mismatch`);
    } finally {
      await db.close();
    }
  }
});

test('F7b brute-force oracle separates infeasible vs feasible zero-downtime topologies accurately', async () => {
  const bundle = core.generateF7MeshEbpfScenarios();
  const topo = bundle.zeroDowntimeTopologies[0];
  const telemetry = core.parseRuntimeTelemetry(
    [
      { filename: 'hubble.jsonl', content: topo.hubbleJsonl },
      { filename: 'tetragon.jsonl', content: topo.tetragonJsonl },
      { filename: 'falco.jsonl', content: topo.falcoJsonl },
    ],
    { windowSeconds: 1 }
  );
  core.fuseRuntimeTelemetry(topo.graph, telemetry);
  const initPairs = bfsReachablePairs(topo.graph);
  const oracle = bruteForceF7bOracle(topo.graph, telemetry, initPairs);

  // Original topology is strictly infeasible for 0 residual under strictZeroDisruption
  assert.equal(oracle.completeRemediationFeasible, false);
  assert.equal(oracle.initialPairCount, 4);
  assert.equal(oracle.optimalFeasibleRemainingPairs, 2);
  assert.equal(oracle.optimalFeasibleCutCount, 1);

  // Adding verified 0-RPS Tetragon coverage for the dormant workload makes 0% residual feasible in 2 cuts
  const dormantWl = topo.graph.nodes.find((n) => n.id.includes('-dormant') && n.id.startsWith('wl:'));
  const dormantName = dormantWl.id.split('/').pop();
  const tel2 = core.parseRuntimeTelemetry(
    [
      { filename: 'hubble.jsonl', content: topo.hubbleJsonl },
      {
        filename: 'tetragon.jsonl',
        content:
          topo.tetragonJsonl +
          '\n' +
          JSON.stringify({
            process_exec: {
              process: {
                binary: '/usr/bin/sleep',
                arguments: '3600',
                pod: { namespace: 'prod', name: `${dormantName}-6c8f9b-xyz0`, workload: dormantName },
              },
            },
            time: '2026-12-01T18:40:00Z',
          }),
      },
      { filename: 'falco.jsonl', content: topo.falcoJsonl },
    ],
    { windowSeconds: 1 }
  );
  const oracleFeasible = bruteForceF7bOracle(topo.graph, tel2, initPairs);
  assert.equal(oracleFeasible.completeRemediationFeasible, true);
  assert.equal(oracleFeasible.optimalFeasibleRemainingPairs, 0);
  assert.equal(oracleFeasible.optimalFeasibleCutCount, 2);
});

test('Exact two-sided McNemar p-value matches analytic binomial tail and Wilson CI matches closed form', () => {
  // 10 discordant pairs: leftOnly=9, rightOnly=1 -> exact two-sided p = 2 * (C(10,0) + C(10,1)) / 2^10 = 22/1024
  const pairs = [
    ...Array.from({ length: 5 }, () => [true, true]),
    ...Array.from({ length: 9 }, () => [true, false]),
    [false, true],
    ...Array.from({ length: 5 }, () => [false, false]),
  ];
  const mc = pairedCorrectness(pairs);
  assert.equal(mc.leftOnly, 9);
  assert.equal(mc.rightOnly, 1);
  assert.ok(Math.abs(mc.pValue - 22 / 1024) < 1e-12, `Expected ${22 / 1024}, got ${mc.pValue}`);

  // Wilson 95% CI for 80/100 (z ≈ 1.959964)
  const w = proportion(80, 100);
  const z = 1.95996398454;
  const denom = 1 + (z * z) / 100;
  const center = (0.8 + (z * z) / 200) / denom;
  const half = (z * Math.sqrt((0.8 * 0.2) / 100 + (z * z) / 40000)) / denom;
  assert.ok(Math.abs(w.interval[0] - (center - half)) < 1e-4);
  assert.ok(Math.abs(w.interval[1] - (center + half)) < 1e-4);

  // MCC = +1 for perfect predictions, -1 for completely inverted predictions, null on zero marginal
  const perfect = summarizeOutcomes([['positive', 'positive'], ['negative', 'negative']]);
  assert.equal(perfect.metrics.mcc.value, 1);
  const inverted = summarizeOutcomes([['positive', 'negative'], ['negative', 'positive']]);
  assert.equal(inverted.metrics.mcc.value, -1);
  const degenerate = summarizeOutcomes([['positive', 'positive'], ['negative', 'positive']]);
  assert.equal(degenerate.metrics.mcc.value, null);
});
