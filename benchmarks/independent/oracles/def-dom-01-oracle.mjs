// Shared oracle helpers for DEF-DOM-01 (used by def-dom-01.test.mjs and def-dom-01-validation.mjs).
import * as O from './graph-oracles.mjs';
import { makeEdge, makeNode, randomGraph } from './random-graphs.mjs';

export function makeChecker(core) {
  return function checkGraph(g) {
    const paths = O.witnessPaths(g);
    const d = core.computeAttackDominators(g.nodes, g.edges, paths);
    const o = O.bridgeOracle(g);
    const problems = [];
    const certified = Object.fromEntries(d.certifiedBridges.map((b) => [b.cutId, b]));
    // (1) soundness: every certified pair is actually broken by applying the cut
    for (const b of d.certifiedBridges) {
      const after = O.reachablePairs(g, new Set([b.cutId]));
      const before = new Set(o.activePairs);
      const broken = [...before].filter((p) => !after.has(p)).length;
      if (broken < b.dominatedPairCount) problems.push(`unsound: ${b.cutId} claims ${b.dominatedPairCount}, applying it breaks ${broken}`);
      for (const id of b.edgeIds) {
        const e = g.edges.find((x) => x.id === id);
        if (!e || e.remediable === false || e.cutId !== b.cutId) problems.push(`witness ${id} of ${b.cutId} is not removable by it`);
      }
    }
    // (2) completeness and exactness against the single-edge oracle
    const shear = Object.keys(certified).sort();
    if (JSON.stringify(shear) !== JSON.stringify(o.edgeLevelBridges)) problems.push(`bridges ${shear} != oracle ${o.edgeLevelBridges}`);
    for (const c of o.edgeLevelBridges) if (certified[c] && certified[c].dominatedPairCount !== o.edgeLevel[c].length) problems.push(`count ${c}`);
    // (3) every count labelled exact equals the whole-cut brute force
    for (const [c, n] of Object.entries(d.exactSingleCutPairCounts)) {
      const exp = (o.cutLevel[c] ?? []).length;
      if (n !== exp) problems.push(`exact count ${c}: ${n} != ${exp}`);
    }
    return problems;
  }
}

// Each slot: absent | (cutId X|Y) x (remediable true|false)
export const SLOT_STATES = [null, ['X', true], ['X', false], ['Y', true], ['Y', false]];
export function* enumerate(layout) {
  const k = layout.length;
  for (let code = 0; code < SLOT_STATES.length ** k; code++) {
    const edges = [];
    let c = code;
    for (let i = 0; i < k; i++) {
      const s = SLOT_STATES[c % SLOT_STATES.length];
      c = Math.floor(c / SLOT_STATES.length);
      if (s) edges.push(makeEdge(`s${i}`, layout[i][0], layout[i][1], s[0], { remediable: s[1] }));
    }
    yield edges;
  }
}


export const LAYOUTS = {
  parallel: { nodes: () => [makeNode('e', { entry: true }), makeNode('a'), makeNode('t', { tz: true })],
    slots: [['e', 'a'], ['e', 'a'], ['a', 't'], ['a', 't'], ['e', 't']] },
  diamond: { nodes: () => [makeNode('e', { entry: true }), makeNode('a'), makeNode('b'), makeNode('t', { tz: true })],
    slots: [['e', 'a'], ['a', 't'], ['e', 'b'], ['b', 't'], ['a', 'b']] },
};
export const randomCase = (seed) => randomGraph(seed * 7919, { n: 5 + (seed % 5), density: 0.35, entries: 1 + (seed % 2), targets: 1 + (seed % 2),
  cutShare: 0.5, permanent: 0.4, dag: seed % 3 === 0 });
export const minimalCounterexample = () => ({ nodes: [makeNode('e', { entry: true }), makeNode('a'), makeNode('t', { tz: true })],
  edges: [makeEdge('p1', 'e', 'a', 'X', { remediable: false }), makeEdge('r1', 'a', 't', 'X'), makeEdge('p2', 'a', 't', 'Y', { remediable: false })] });
