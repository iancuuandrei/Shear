import { describe, expect, it } from 'vitest';
import type { GraphEdge, GraphNode } from './model/types.js';
import {
  solveProtectedRepair,
  verifyProtectedRepair,
  type ProtectedRepairContract,
} from './engine/protectedRepair.js';
import type { KernelGraphInput } from './engine/verificationKernel.js';

function model(groups = 1): { graph: KernelGraphInput; contract: ProtectedRepairContract } {
  const ids = ['entry', 'target'];
  const edges: GraphEdge[] = [];
  const weights: Record<string, number> = {};
  const contract: ProtectedRepairContract = { version: 1, nodes: [], edges: [], required: [], weights };
  for (let group = 0; group < groups; group++) {
    const caller = 'caller' + group;
    const store = 'store' + group;
    contract.nodes.push(caller, store);
    contract.required.push({ from: caller, to: store });
    for (let lane = 0; lane < 2; lane++) {
      const i = 2 * group + lane;
      const mid = 'mid' + i;
      ids.push(mid);
      const broad = 'broad' + i;
      const narrow = 'narrow' + i;
      weights[broad] = 1;
      weights[narrow] = 2;
      contract.edges.push({ from: caller, to: store, cutId: broad });
      for (const [from, to, cutId] of [
        ['entry', mid, broad],
        [mid, 'target', narrow],
      ]) {
        edges.push({
          id: cutId,
          from,
          to,
          cutId,
          remediable: true,
          kind: 'RBAC_EXEC_POD',
          layer: 'rbac',
          technique: '',
          mitreId: '',
          severity: 'LOW',
          weight: 1,
          evidenceState: 'PROVEN',
          remediationKind: 'remove-binding',
          remediationTitle: '',
          remediationSummary: '',
          remediationPatch: '',
          reason: '',
          sourceFile: 'fixture',
          sourceLine: 1,
          resourceRef: '',
        });
      }
    }
  }
  const nodes: GraphNode[] = ids.map((id) => ({
    id,
    label: 'Principal',
    kind: 'Identity',
    name: id,
    namespace: '',
    isEntryPoint: id === 'entry',
    tierZero: id === 'target',
    internetExposed: false,
    riskScore: 0,
    summary: '',
    sourceFile: 'fixture',
    sourceLine: 1,
    metadata: {},
  }));
  return { graph: { nodes, edges }, contract };
}

describe('protected repair', () => {
  it('proves the cheapest jointly feasible repair and rejects an incomplete service split', () => {
    const { graph, contract } = model();
    const result = solveProtectedRepair(graph, contract);
    expect(result).toMatchObject({ status: 'optimal', cost: 3, lowerBound: 3, inputCoverage: 'unknown' });
    expect(result.selectedCutIds?.filter((c) => c.startsWith('broad'))).toHaveLength(1);
    expect(verifyProtectedRepair(graph, contract, result).valid).toBe(true);
    const split = result.proof.find((p) => p.reason.kind === 'split')?.reason;
    expect(split?.kind).toBe('split');
    if (split?.kind !== 'split') throw new Error('expected service split');
    split.boundary.pop();
    expect(verifyProtectedRepair(graph, contract, result).valid).toBe(false);
  });

  it('keeps eligible options distinct from explicit integer prices, including on uncertain edges', () => {
    const { graph, contract } = model();
    graph.edges[0].evidenceState = 'UNKNOWN';
    graph.edges[0].patchAvailable = false;
    const result = solveProtectedRepair(graph, contract);
    expect(result.selectedCutIds).toEqual(['broad1', 'narrow0']);
    expect(verifyProtectedRepair(graph, contract, result).valid).toBe(true);
    graph.edges[1].patchAvailable = false;
    const impossible = solveProtectedRepair(graph, contract);
    expect(impossible.status).toBe('infeasible');
    expect(verifyProtectedRepair(graph, contract, impossible).valid).toBe(true);
  });

  it('replays each independent component against its matching inputs', () => {
    const { graph, contract } = model(2);
    const result = solveProtectedRepair(graph, contract);
    expect(result).toMatchObject({ status: 'optimal', cost: 6, lowerBound: 6 });
    expect(result.factors).toHaveLength(2);
    expect(verifyProtectedRepair(graph, contract, result).valid).toBe(true);
    const reversed = { ...result, factors: [...result.factors!].reverse() };
    expect(verifyProtectedRepair(graph, contract, reversed).valid).toBe(false);
    expect(
      verifyProtectedRepair(graph, contract, { ...result, factors: result.factors!.slice(1) }).valid
    ).toBe(false);
  });

  it('binds even a zero-budget receipt to collection coverage and edit eligibility', () => {
    const { graph, contract } = model();
    graph.parseCoverage = {
      totalDocumentsSeen: 2,
      acceptedDocuments: 1,
      malformedDocuments: 1,
      unsupportedDocuments: 0,
      complete: false,
      warnings: [],
    };
    const result = solveProtectedRepair(graph, contract, { timeBudgetMs: 0 });
    expect(result).toMatchObject({ status: 'budget', lowerBound: 0, cost: null, inputCoverage: 'partial' });
    expect(verifyProtectedRepair(graph, contract, result).valid).toBe(true);
    expect(verifyProtectedRepair(graph, contract, { ...result, inputCoverage: 'complete' }).valid).toBe(
      false
    );
    graph.edges[0].patchAvailable = false;
    expect(verifyProtectedRepair(graph, contract, result).valid).toBe(false);
  });

  it('retains a verifiable global lower bound when the branch budget ends', () => {
    const { graph, contract } = model();
    const result = solveProtectedRepair(graph, contract, { maxSubproblems: 1 });
    expect(result).toMatchObject({ status: 'budget', cost: null, lowerBound: 2 });
    expect(verifyProtectedRepair(graph, contract, result).valid).toBe(true);
    expect(verifyProtectedRepair(graph, contract, { ...result, lowerBound: 3 }).valid).toBe(false);
  });

  it('rejects overlapping entry and target sets', () => {
    const { graph, contract } = model();
    graph.nodes[0].tierZero = true;
    expect(() => solveProtectedRepair(graph, contract)).toThrow(/disjoint/);
  });
});
