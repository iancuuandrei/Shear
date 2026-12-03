import { describe, expect, it } from 'vitest';
import type { GraphEdge, GraphNode } from './model/types.js';
import { solveProtectedRepair, verifyProtectedRepair, type ProtectedRepairContract } from './engine/protectedRepair.js';

function instance(groups: number) {
  const ids = ['source', 'target'];
  const edges: GraphEdge[] = [];
  const contract: ProtectedRepairContract = { version: 1, nodes: [], edges: [], required: [], weights: {} };
  for (let g = 0; g < groups; g++) {
    const from = 'caller' + g, to = 'dependency' + g;
    contract.nodes.push(from, to);
    contract.required.push({ from, to });
    for (let lane = 0; lane < 2; lane++) {
      const i = 2 * g + lane;
      ids.push('middle' + i);
      for (const [src, dst, cut, weight] of [
        ['source', 'middle' + i, 'a' + i, 1], ['middle' + i, 'target', 'b' + i, 2],
      ] as const) {
        contract.weights![cut] = weight;
        edges.push({
          id: cut, from: src, to: dst, cutId: cut, remediable: true, kind: 'BOUND_TO_ROLE', layer: 'rbac',
          technique: '', mitreId: '', severity: 'LOW', weight: 1, evidenceState: 'PROVEN',
          remediationKind: 'remove-binding', remediationTitle: '', remediationSummary: '', remediationPatch: '',
          reason: '', sourceFile: '', sourceLine: 1, resourceRef: '',
        });
      }
      contract.edges.push({ from, to, cutId: 'a' + i });
    }
  }
  const nodes: GraphNode[] = ids.map(id => ({
    id, isEntryPoint: id === 'source', tierZero: id === 'target', label: 'Principal', kind: 'Identity',
    name: id, namespace: '', internetExposed: false, riskScore: 0, summary: '', sourceFile: '', sourceLine: 1, metadata: {},
  }));
  return { graph: { nodes, edges }, contract };
}

describe('incremental protected repair', () => {
  it('can replay an unchanged factorized result with zero fresh search and independent result objects', () => {
    const { graph, contract } = instance(3);
    const previous = solveProtectedRepair(graph, contract);
    const next = solveProtectedRepair(graph, contract, { previous, maxSubproblems: 0 });
    expect(next.status).toBe('optimal');
    expect(next.cost).toBe(previous.cost);
    expect(next.reusedSubproblems).toBe(previous.subproblems);
    expect(next.subproblems).toBe(previous.subproblems);
    previous.factors![0].proof.length = 0;
    expect(verifyProtectedRepair(graph, contract, next).valid).toBe(true);
    expect(solveProtectedRepair(graph, contract, { previous: next, timeBudgetMs: 0 }).status).toBe('budget');
  });

  it('recomputes only the changed component against the current price contract', () => {
    const { graph, contract } = instance(3);
    const previous = solveProtectedRepair(graph, contract);
    contract.weights!.a0 = 99;
    contract.weights!.a1 = 99;
    const cold = solveProtectedRepair(graph, contract);
    const next = solveProtectedRepair(graph, contract, { previous, maxSubproblems: cold.factors![0].subproblems });
    expect(next.cost).toBe(cold.cost);
    expect(next.cost).not.toBe(previous.cost);
    expect(next.subproblems - next.reusedSubproblems!).toBe(cold.factors![0].subproblems);
    expect(verifyProtectedRepair(graph, contract, next).valid).toBe(true);
  });

  it('rejects an invalid component proof even if its digests match, and recomputes it', () => {
    const { graph, contract } = instance(2);
    const previous = solveProtectedRepair(graph, contract);
    const bad = structuredClone(previous);
    bad.factors![0].proof.pop();
    const result = solveProtectedRepair(graph, contract, { previous: bad });
    expect(result.status).toBe('optimal');
    expect(result.reusedSubproblems).toBe(previous.factors![1].subproblems);
    expect(verifyProtectedRepair(graph, contract, result).valid).toBe(true);
  });

  it('locates proofs by current incidence even when an edit joins two components', () => {
    const { graph, contract } = instance(3);
    const previous = solveProtectedRepair(graph, contract);
    graph.edges.push({ ...graph.edges[0], id: 'bridge', from: 'middle0', to: 'middle2', cutId: '', remediable: false });
    const cold = solveProtectedRepair(graph, contract);
    const next = solveProtectedRepair(graph, contract, { previous });
    expect(next.factors?.length).toBe(2);
    expect(next.reusedSubproblems).toBe(previous.factors![2].subproblems);
    expect(next.cost).toBe(cold.cost);
    expect(verifyProtectedRepair(graph, contract, next).valid).toBe(true);
  });

  it('can recover completed factors from an interrupted run and replay an infeasibility proof', () => {
    const { graph, contract } = instance(2);
    const partial = solveProtectedRepair(graph, contract, { maxSubproblems: 3 });
    expect(partial.status).toBe('budget');
    const next = solveProtectedRepair(graph, contract, { previous: partial, maxSubproblems: 3 });
    expect(next.status).toBe('optimal');
    expect(next.reusedSubproblems).toBe(3);
    contract.required.push({ from: 'dependency0', to: 'caller0' });
    const impossible = solveProtectedRepair(graph, contract);
    expect(impossible.status).toBe('infeasible');
    const replay = solveProtectedRepair(graph, contract, { previous: impossible, maxSubproblems: 0 });
    expect(replay.status).toBe('infeasible');
    expect(replay.reusedSubproblems).toBe(impossible.subproblems);
    expect(verifyProtectedRepair(graph, contract, replay).valid).toBe(true);
  });
});
