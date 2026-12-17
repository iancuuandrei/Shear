// Regression tests for DEF-DOM-01 (computeAttackDominators certified a cut through a permanent edge).
//
// Violated invariant (soundness of bridge certification):
//   For every certified bridge c and every pair (s, t) it claims to dominate, applying c must disconnect s from t,
//   where "applying c" removes exactly the edges isEdgeRemovedByCuts removes: cutId === c AND remediable !== false.
//   Equivalently, the witness edge of a certified bridge must itself be removable by c.
//   Corollary for exact counts: exactSingleCutPairCounts[c] = |{active pairs disconnected by applying c}|.
//
// Graphs are generic and domain-neutral (opaque nodes e, a, b, t). The reference is graph-oracles.mjs, which shares
// no code with @shear/core. Coverage:
//   * the minimal 3-node counterexample,
//   * exhaustive enumeration of every multigraph over two fixed edge-slot layouts where each slot is absent or
//     carries cutId X|Y with remediable true|false (2 x 5^5 = 6,250 graphs),
//   * 2,000 random digraphs biased towards cutIds shared between permanent and remediable edges.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as O from './graph-oracles.mjs';
import { makeEdge, makeNode, randomGraph } from './random-graphs.mjs';
import * as core from '../../../packages/core/dist/index.js';
import { makeChecker, enumerate } from './def-dom-01-oracle.mjs';

const checkGraph = makeChecker(core);

test('DEF-DOM-01 minimal counterexample: a cut whose only dominating edge is permanent is not certified', () => {
  const g = { nodes: [makeNode('e', { entry: true }), makeNode('a'), makeNode('t', { tz: true })],
    edges: [makeEdge('p1', 'e', 'a', 'X', { remediable: false }), makeEdge('r1', 'a', 't', 'X'), makeEdge('p2', 'a', 't', 'Y', { remediable: false })] };
  const d = core.computeAttackDominators(g.nodes, g.edges, O.witnessPaths(g));
  assert.deepEqual(d.certifiedBridges, []);
  assert.equal(d.exactSingleCutPairCounts.X ?? 0, 0);
  assert.equal(core.computeExactUnboundedReachability(g.nodes, g.edges, new Set(['X']), { mode: 'count-only' }).reachablePairs, 1);
  assert.deepEqual(checkGraph(g), []);
});

test('DEF-DOM-01 counterexample variants: permanent witness upstream, downstream, and as the only edge of the cut', () => {
  const N = [makeNode('e', { entry: true }), makeNode('a'), makeNode('t', { tz: true })];
  const cases = [
    // permanent edge downstream carries X; remediable X edge sits on a bypassed branch
    [makeEdge('r1', 'e', 'a', 'Y'), makeEdge('p1', 'a', 't', 'X', { remediable: false }), makeEdge('r2', 'e', 't', 'X')],
    // cut consisting only of a permanent edge
    [makeEdge('p1', 'e', 'a', 'X', { remediable: false }), makeEdge('r1', 'a', 't', 'Y')],
    // genuine bridge next to a permanent edge with the same cutId: X must still be certified via r1
    [makeEdge('p1', 'e', 'a', 'X', { remediable: false }), makeEdge('r1', 'a', 't', 'X')],
  ];
  for (const edges of cases) assert.deepEqual(checkGraph({ nodes: N, edges }), [], JSON.stringify(edges.map((e) => [e.id, e.cutId, e.remediable])));
  const genuine = core.computeAttackDominators(N, cases[2], O.witnessPaths({ nodes: N, edges: cases[2] }));
  assert.deepEqual(genuine.certifiedBridges.map((b) => [b.cutId, b.edgeIds]), [['X', ['r1']]]);
});

test('exhaustive: all 3,125 graphs on e->a(x2), a->t(x2), e->t with mixed cutIds/remediability', () => {
  const nodes = [makeNode('e', { entry: true }), makeNode('a'), makeNode('t', { tz: true })];
  let n = 0;
  for (const edges of enumerate([['e', 'a'], ['e', 'a'], ['a', 't'], ['a', 't'], ['e', 't']])) {
    const p = checkGraph({ nodes, edges });
    assert.deepEqual(p, [], JSON.stringify(edges.map((e) => [e.from, e.to, e.cutId, e.remediable])));
    n++;
  }
  assert.equal(n, 3125);
});

test('exhaustive: all 3,125 graphs on a two-branch diamond e->a, a->t, e->b, b->t, a->b', () => {
  const nodes = [makeNode('e', { entry: true }), makeNode('a'), makeNode('b'), makeNode('t', { tz: true })];
  let n = 0;
  for (const edges of enumerate([['e', 'a'], ['a', 't'], ['e', 'b'], ['b', 't'], ['a', 'b']])) {
    assert.deepEqual(checkGraph({ nodes, edges }), [], JSON.stringify(edges.map((e) => [e.from, e.to, e.cutId, e.remediable])));
    n++;
  }
  assert.equal(n, 3125);
});

test('random: 2,000 generic digraphs with heavy permanent/remediable cutId sharing', () => {
  for (let seed = 1; seed <= 2000; seed++) {
    const g = randomGraph(seed * 7919, { n: 5 + (seed % 5), density: 0.35, entries: 1 + (seed % 2), targets: 1 + (seed % 2),
      cutShare: 0.5, permanent: 0.4, dag: seed % 3 === 0 });
    assert.deepEqual(checkGraph(g), [], `seed ${seed * 7919}`);
  }
});
