import { describe, expect, it } from 'vitest';
import type { GraphEdge, GraphNode } from './model/types.js';
import {
  exhaustiveBruteForceOptimalCut,
  solveCertifyingOptimalCut,
} from './engine/certifyingOptimizer.js';
import { verifySecurityCertificate } from './engine/verificationKernel.js';

type Arc = readonly [from: string, to: string, cut?: string, weight?: number];
function fixture(arcs: Arc[]) {
  const ids = new Set(arcs.flatMap(([from, to]) => [from, to]));
  const nodes: GraphNode[] = [...ids].map(id => ({
    id, label: 'Principal', kind: 'Identity', name: id, namespace: '', tierZero: id.startsWith('target'),
    isEntryPoint: id.startsWith('entry'), internetExposed: false, riskScore: 0, summary: '',
    sourceFile: 'fixture', sourceLine: 1, metadata: {},
  }));
  const cutWeights: Record<string, number> = {};
  const edges: GraphEdge[] = arcs.map(([from, to, cut, weight], i) => {
    if (cut) cutWeights[cut] = weight ?? 1;
    return {
      id: String(i), from, to, cutId: cut ?? '', remediable: Boolean(cut), kind: 'RBAC_EXEC_POD',
      layer: 'rbac', technique: '', mitreId: '', severity: 'LOW', weight: 1, evidenceState: 'PROVEN',
      remediationKind: 'remove-binding', remediationTitle: '', remediationSummary: '', remediationPatch: '',
      reason: '', sourceFile: 'fixture', sourceLine: 1, resourceRef: '',
    };
  });
  return { graph: { nodes, edges }, cutWeights };
}
function lanes(): Arc[] {
  const arcs: Arc[] = [['entry', 'fork'], ['join', 'target']];
  for (let i = 0; i < 4; i++) {
    arcs.push(['fork', 'mid' + i, 'a' + i, 1.25], ['mid' + i, 'end' + i, 'a' + i, 1.25],
      ['end' + i, 'join', 'b' + i, 3]);
  }
  return arcs;
}

describe('disjoint label path packing', () => {
  it('certifies fractional minima with repeated labels and shared permanent arcs', () => {
    const { graph, cutWeights } = fixture(lanes());
    const { selectedCutIds, certificate } = solveCertifyingOptimalCut(graph, {
      cutWeights, initialIncumbentCutIds: ['b0', 'b1', 'b2', 'b3'],
    });
    expect(selectedCutIds).toEqual(['a0', 'a1', 'a2', 'a3']);
    expect(certificate.incumbentCost).toBe(12);
    expect(certificate.verifiedCost).toBe(5);
    expect(certificate.branchNodesExplored).toBe(0);
    expect(certificate.dualWitnesses).toHaveLength(4);
    expect(verifySecurityCertificate(graph, certificate, {
      cutWeights, requireOptimality: true, requireSeparationCertificate: true,
    }).valid).toBe(true);
  });

  it('checks the original graph when the shortest-path layer omits a longer route', () => {
    const { graph, cutWeights } = fixture([...lanes(), ['entry', 'target', 'short', 0.125],
      ['join', 'fork', 'cycle', 3], ['entry2', 'target2', 'second', 1]]);
    const expected = exhaustiveBruteForceOptimalCut(graph, cutWeights);
    const result = solveCertifyingOptimalCut(graph, { cutWeights });
    expect(result.certificate.verifiedCost).toBe(6.125);
    expect(result.certificate.verifiedCost).toBe(expected.optimalCost);
    expect(verifySecurityCertificate(graph, result.certificate, { cutWeights }).valid).toBe(true);
  });

  it('charges a label shared by distinct routes once and respects excluded edits', () => {
    const { graph, cutWeights } = fixture([...lanes(), ['entry', 'x', 'a0', 1.25],
      ['x', 'target', 'extra', 4], ['mid1', 'end2', 'a2', 1.25]]);
    const options = { cutWeights, excludedCutIds: ['a0'] };
    const expected = exhaustiveBruteForceOptimalCut(graph, cutWeights, options);
    const result = solveCertifyingOptimalCut(graph, options);
    expect(result.selectedCutIds).not.toContain('a0');
    expect(result.certificate.verifiedCost).toBe(expected.optimalCost);
    expect(verifySecurityCertificate(graph, result.certificate, options).valid).toBe(true);
  });

  it('certifies a shared edit paid for by two overlapping dual witnesses', () => {
    const arcs = lanes().filter(([from]) => from !== 'fork');
    for (let i = 0; i < 4; i++) {
      arcs.push(['fork', 'mid' + i, i < 2 ? 'shared' : 'a' + i, i < 2 ? 2 : 1.25]);
    }
    // Each branch costs 1.25 to cut individually; the shared edit costs 2.
    const { graph, cutWeights } = fixture([...arcs, ['entry2', 'target2', 'one', 1]]);
    const res = solveCertifyingOptimalCut(graph, { cutWeights });
    expect(res.selectedCutIds).toContain('shared');
    expect(res.certificate.verifiedCost).toBe(5.5);
    expect(res.certificate.branchNodesExplored).toBe(0);
    expect(verifySecurityCertificate(graph, res.certificate, { cutWeights }).valid).toBe(true);
  });

  it('uses exact search when the witness packing has a fractional integrality gap', () => {
    const triangle: Arc[] = [
      ['entry', 'ab', 'x'], ['ab', 'target', 'y'],
      ['entry', 'bc', 'y'], ['bc', 'target', 'z'],
      ['entry', 'ca', 'z'], ['ca', 'target', 'x'],
    ];
    const { graph, cutWeights } = fixture([...lanes(), ...triangle]);
    const expected = exhaustiveBruteForceOptimalCut(graph, cutWeights);
    const res = solveCertifyingOptimalCut(graph, { cutWeights });
    expect(res.certificate.verifiedCost).toBe(7);
    expect(res.certificate.verifiedCost).toBe(expected.optimalCost);
    expect(verifySecurityCertificate(graph, res.certificate, { cutWeights }).valid).toBe(true);
  });

  it('matches independent exhaustive reachability on 256 weighted cyclic multi-terminal graphs', () => {
    let state = 0x5ea71;
    function draw(bound: number): number {
      state = (Math.imul(1664525, state) + 1013904223) >>> 0;
      return Math.floor(state / 4294967296 * bound);
    }
    const names = ['entryA', 'entryB', 'm0', 'm1', 'm2', 'm3', 'targetA', 'targetB'];
    for (let trial = 0; trial < 256; trial++) {
      const labels = 8 + draw(3);
      const costs = Array.from({ length: labels }, () => (1 + draw(16)) / 4);
      const numeric: [number, number, number][] = [];
      for (let i = 0; i < 2 * labels + 4; i++) {
        const from = draw(names.length);
        const to = (from + 1 + draw(names.length - 1)) % names.length;
        numeric.push([from, to, i < labels ? i : draw(labels)]);
      }
      let optimum = Infinity;
      for (let mask = 0; mask < 1 << labels; mask++) {
        let cost = 0;
        for (let c = 0; c < labels; c++) if (mask & (1 << c)) cost += costs[c];
        if (cost >= optimum) continue;
        let reached = 3;
        let previous: number;
        do {
          previous = reached;
          for (const [from, to, label] of numeric) {
            if ((reached & (1 << from)) && !(mask & (1 << label))) reached |= 1 << to;
          }
        } while (reached !== previous && !(reached & 0xc0));
        if (!(reached & 0xc0)) optimum = cost;
      }

      const { graph, cutWeights } = fixture(numeric.map(([u, v, c]) =>
        [names[u], names[v], 'c' + c, costs[c]]));
      const { certificate } = solveCertifyingOptimalCut(graph, { cutWeights });
      expect(certificate.provenOptimal).toBe(true);
      expect(certificate.verifiedCost).toBe(optimum);
      expect(verifySecurityCertificate(graph, certificate, { cutWeights }).valid).toBe(true);
    }
  });

});
