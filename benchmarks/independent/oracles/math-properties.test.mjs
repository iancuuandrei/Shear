// node --test benchmarks/independent/oracles/math-properties.test.mjs
// Property, metamorphic, exhaustive and oracle self-tests. A failing property is never "fixed" by editing the
// test: failures must be classified (see run-math-verification.mjs). The engine defect found by the audit
// (DEF-DOM-01, cutId shared by a permanent and a remediable edge) was fixed in dominators.ts on 2026-12-18;
// the properties that used to tolerate that single failure class now require zero failures, and the defect has
// its own exhaustive regression suite in def-dom-01.test.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as O from './graph-oracles.mjs';
import { makeEdge, makeNode, mulberry32 } from './random-graphs.mjs';
import * as P from './math-properties.mjs';
import { nativeWasmEquivalence } from './native-wasm-equivalence.mjs';
import { f7b, f7c, f9 } from './f7-f9-independent.mjs';

const clean = (r) => {
  assert.ok(r.instances > 0, `${r.id}: no instances`);
  assert.equal(r.failures, 0, `${r.id}: ${r.failures} failures, first: ${JSON.stringify(r.counterexamples[0])?.slice(0, 600)}`);
};
const onlyKnown = (r) => {
  const cls = r.failureClasses ?? {};
  const total = Object.values(cls).reduce((a, b) => a + b, 0);
  assert.equal(total, r.failures, `${r.id}: unclassified failures`);
  assert.deepEqual(Object.keys(cls).filter((k) => k !== P.KNOWN_DEFECT_CLASS), [], `${r.id}: failure outside known defect class`);
};

// ---------------- oracle self-tests (the oracles must be right before they judge anything) ----------------
test('oracle: Edmonds–Karp equals exhaustive arc-subset min cut on 200 random small networks', () => {
  for (let s = 1; s <= 200; s++) {
    const rnd = mulberry32(s);
    const arcs = [];
    for (let u = 0; u < 5; u++) for (let v = 0; v < 5; v++) if (u !== v && rnd() < 0.35) arcs.push({ from: `v${u}`, to: `v${v}`, capacity: 1 + Math.floor(rnd() * 9) });
    const ek = O.edmondsKarp(arcs, 'v0', 'v4');
    if (arcs.length <= 14) assert.equal(ek.value, O.exhaustiveArcCut(arcs, 'v0', 'v4'), `seed ${s}`);
  }
});

test('oracle: independent Held-Karp equals m! brute force', () => {
  for (let s = 1; s <= 60; s++) {
    const rnd = mulberry32(s);
    const cuts = ['a', 'b', 'c', 'd', 'e', 'f'].slice(0, 2 + (s % 5));
    const d = Object.fromEntries(cuts.map((c) => [c, 0.25 + Math.floor(rnd() * 8)]));
    const pairsOf = Object.fromEntries(cuts.map((c) => [c, new Set([...'pqrst'].filter(() => rnd() < 0.5))]));
    const R = (applied) => [...'pqrst'].filter((x) => ![...applied].some((c) => pairsOf[c].has(x))).length;
    const bf = O.bruteForceSequence(cuts, d, R).optimum;
    assert.ok(Math.abs(O.heldKarpSequence(cuts, d, R).optimum - bf) < 1e-9);
  }
});

test('oracle: hand-checked graphs (diamond, chain, permanent bypass)', () => {
  const g = { nodes: [makeNode('e', { entry: true }), makeNode('a'), makeNode('b'), makeNode('j'), makeNode('t', { tz: true })],
    edges: [makeEdge('s', 'e', 'a', 'stem'), makeEdge('l', 'a', 'b', 'left'), makeEdge('r', 'a', 'j', 'right'),
      makeEdge('l2', 'b', 'j', 'left2'), makeEdge('k', 'j', 't', 'sink')] };
  const b = O.bridgeOracle(g);
  assert.deepEqual(b.edgeLevelBridges, ['sink', 'stem']);
  assert.deepEqual(b.maximalBridges, ['sink', 'stem']);
  const m = O.exhaustiveMinCut(g, { stem: 3, left: 1, right: 1, left2: 1, sink: 5 });
  assert.equal(m.optimalCost, 2);
  const perm = { ...g, edges: [...g.edges, makeEdge('p', 'e', 't', 'perm', { remediable: false })] };
  const m2 = O.exhaustiveMinCut(perm, { stem: 3, left: 1, right: 1, left2: 1, sink: 5, perm: 1 });
  assert.equal(m2.zeroResidualFeasible, false);
  assert.equal(m2.optimalCost, 0);
  const dom = O.naiveDominators('e', ['e', 'a', 'b', 'j', 't'], g.edges);
  assert.equal(dom.idom.t, 'j');
  assert.equal(dom.idom.j, 'a');
});

// ---------------- engine properties ----------------
test('P01 reachability pairs and zero-reachability certificates', () => clean(P.pReachability(250)));
test('P02/P03 bridges and exact single-cut counts: no failures without permanent edges', () => {
  for (const r of P.pBridges(250, { permanent: 0 }, '-no-permanent-edges')) clean(r);
});
test('P02/P03 bridges and exact counts with permanent edges sharing cutIds: no failures (DEF-DOM-01 fixed)', () => {
  for (const r of P.pBridges(300, { permanent: 0.3, cutShare: 0.4 }, '-stress')) clean(r);
});
test('P04 dominator tree: exhaustive 4-vertex digraphs + random', () => clean(P.pDominatorTree(150)));
test('P05 Dinic min cut vs Edmonds–Karp / exhaustive', () => clean(P.pDinic(250)));
test('P06/P07 brute-force and certifying optimizer vs exhaustive optimum (incl. infeasible-to-zero)', () => {
  for (const r of P.pOptimalCut(200)) clean(r);
});
test('P08 certificate verification rejects forgeries', () => clean(P.pCertificates(120)));
test('P09 security margin vs exhaustive guard enumeration', () => clean(P.pMargin(200)));
test('P10/P11 anytime sequencing vs permutation brute force', () => { for (const r of P.pAnytime(80)) clean(r); });
test('P12 metamorphic relations: no failures (DEF-DOM-01 fixed)', () => clean(P.pMetamorphic(100)));
test('P13 determinism', () => clean(P.pDeterminism(60)));
test('P14/P15 Relate Cypher reachability and planner feasibility', async () => {
  for (const r of await P.pAnalyzer(25)) clean(r);
});

test('DEF-DOM-01 no longer reproduces on the minimal counterexample', () => {
  assert.equal(P.knownBridgeDefectRepro().defectReproduces, false);
});
test('DEF-DOM-01 correct behaviour: a cut whose only dominating edge is permanent is not a certified bridge', () => {
  const r = P.knownBridgeDefectRepro();
  assert.ok(!r.certifiedBridges.some((b) => b.cutId === 'X'));
  assert.equal(r.exactSingleCutPairCounts.X ?? 0, 0);
});

// ---------------- native / WASM and protocol fixtures ----------------
test('native and WASM Relate return identical result sets and agree with BFS', async () => {
  const r = await nativeWasmEquivalence({ instances: 10 });
  for (const [k, d] of Object.entries(r.dimensions)) {
    assert.equal(d.errors + d.skipped, 0, k);
    assert.equal(d.nativeWasmMatch, d.executed, k);
    assert.equal(d.oracleMatch, d.oracleChecked, k);
  }
});

test('F7c: Shear bridges equal the edge-level oracle and margins equal exhaustive enumeration on all 16 fixtures', () => {
  const r = f7c();
  assert.equal(r.summary.shearEqualsEdgeLevelOracle, 16);
  assert.equal(r.summary.marginEqualsExhaustive, 16);
  assert.equal(r.summary.fixtureEqualsMaximalOracle, 16); // the fixture encodes the "maximal bridge" definition
});

test('F7b: Shear plan uses only independently-safe cuts and attains the strict-regime optimum', async () => {
  const r = await f7b();
  assert.equal(r.summary.shearUsesOnlyIndependentlySafeCuts, 12);
  assert.equal(r.summary.shearMatchesStrictOptimumResidual, 12);
  assert.equal(r.summary.strictFeasibleToZero, 0);
});

test('F9: engine margin equals exhaustive guard enumeration on all 9 margin cases', async () => {
  const r = await f9();
  assert.equal(r.summary.shearEqualsExhaustive, r.summary.checked);
});
