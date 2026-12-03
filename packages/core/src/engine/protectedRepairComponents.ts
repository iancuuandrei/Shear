import type { KernelGraphInput } from './verificationKernel.js';
import type { ProtectedRepairContract } from './protectedRepair.js';

type Component = { graph: KernelGraphInput; contract: ProtectedRepairContract };

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Union-find on independent namespaces for interior nodes, edits, edges and service nodes. */
class Incidence {
  private readonly ids = new Map<string, number>();
  private readonly parents: number[] = [];
  private readonly sizes: number[] = [];

  index(key: string): number {
    const old = this.ids.get(key);
    if (old !== undefined) return old;
    const id = this.parents.length;
    this.ids.set(key, id);
    this.parents.push(id);
    this.sizes.push(1);
    return id;
  }

  root(index: number): number {
    while (this.parents[index] !== index) {
      this.parents[index] = this.parents[this.parents[index]];
      index = this.parents[index];
    }
    return index;
  }

  join(first: number, second: number): void {
    let a = this.root(first);
    let b = this.root(second);
    if (a === b) return;
    if (this.sizes[a] < this.sizes[b]) [a, b] = [b, a];
    this.parents[b] = a;
    this.sizes[a] += this.sizes[b];
  }
}

/**
 * Split a validated deletion-only instance into independent objective terms.
 * A directed security path stays in one component because it can meet a terminal
 * only at the beginning or end. Shared edit labels, service edges and each service
 * obligation join components before they are emitted. Thus no selected edit can
 * affect any other component's security, service constraints, or cost.
 */
export function splitProtectedProblem(
  graph: KernelGraphInput,
  contract: ProtectedRepairContract
): Component[] {
  if (graph.blockedEdges?.length || graph.edges.length < 2) return [];
  const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
  if (graph.nodes.some((n) => n.isEntryPoint && n.tierZero)) return [];
  const dsu = new Incidence();
  const edgeIndex: number[] = [];
  for (const edge of graph.edges) {
    const from = nodeById.get(edge.from);
    const to = nodeById.get(edge.to);
    // Leave unusual eligibility and mixed evidence to the unsplit verifier.
    if (
      !from ||
      !to ||
      from.tierZero ||
      to.isEntryPoint ||
      edge.evidenceState === 'BLOCKED' ||
      edge.patchAvailable === false ||
      edge.remediationCost === Infinity
    )
      return [];
    const here = dsu.index('edge:' + edge.id);
    edgeIndex.push(here);
    if (!from.isEntryPoint) dsu.join(here, dsu.index('security:' + from.id));
    if (!to.tierZero) dsu.join(here, dsu.index('security:' + to.id));
    if (edge.cutId) dsu.join(here, dsu.index('label:' + edge.cutId));
  }
  const serviceIndex = (node: string) => dsu.index('service:' + node);
  for (const edge of contract.edges) {
    const here = serviceIndex(edge.from);
    dsu.join(here, serviceIndex(edge.to));
    if (edge.cutId) dsu.join(here, dsu.index('label:' + edge.cutId));
  }
  for (const required of contract.required) dsu.join(serviceIndex(required.from), serviceIndex(required.to));

  const byRoot = new Map<number, number[]>();
  for (const [index, id] of edgeIndex.entries()) {
    const root = dsu.root(id);
    const existing = byRoot.get(root);
    if (existing) existing.push(index);
    else byRoot.set(root, [index]);
  }
  if (byRoot.size < 2) return [];
  const groups = new Map<number, Component>();
  for (const [root, indices] of byRoot) {
    const edges = indices.map((i) => graph.edges[i]).sort((a, b) => compare(a.id, b.id));
    const endpoints = new Set<string>();
    const weights: Record<string, number> = Object.create(null);
    for (const edge of edges) {
      endpoints.add(edge.from);
      endpoints.add(edge.to);
      if (edge.cutId && contract.weights && Object.hasOwn(contract.weights, edge.cutId)) {
        weights[edge.cutId] = contract.weights[edge.cutId];
      }
    }
    const nodes = [...endpoints].sort(compare).map((id) => nodeById.get(id)!);
    if (!nodes.some((n) => n.isEntryPoint) || !nodes.some((n) => n.tierZero)) return [];
    groups.set(root, {
      graph: { nodes, edges, ...(graph.parseCoverage && { parseCoverage: graph.parseCoverage }) },
      contract: { version: 1, nodes: [], edges: [], required: [], weights },
    });
  }

  const groupFor = (node: string) => groups.get(dsu.root(serviceIndex(node)));
  for (const node of contract.nodes) groupFor(node)?.contract.nodes.push(node);
  for (const edge of contract.edges) {
    const group = groupFor(edge.from);
    if (!group) return []; // A service-only component may itself make the contract infeasible.
    group.contract.edges.push(edge);
  }
  for (const pair of contract.required) {
    const group = groupFor(pair.from);
    if (!group) return [];
    group.contract.required.push(pair);
  }
  for (const group of groups.values()) {
    group.contract.nodes.sort(compare);
    group.contract.edges.sort(
      (a, b) => compare(a.from, b.from) || compare(a.to, b.to) || compare(a.cutId ?? '', b.cutId ?? '')
    );
    group.contract.required.sort((a, b) => compare(a.from, b.from) || compare(a.to, b.to));
  }
  return [...groups.values()].sort((a, b) => compare(a.graph.edges[0].id, b.graph.edges[0].id));
}
