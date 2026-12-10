import { splitProtectedProblem } from './protectedRepairComponents.js';
import type { RemediationOptimalityCertificate } from '../model/types.js';
import { MAX_SAFE_TOTAL_COST, solveCertifyingOptimalCut } from './certifyingOptimizer.js';
import {
  computeKernelSnapshotDigest,
  kernelSha256Hex,
  verifySecurityCertificate,
  type KernelGraphInput,
} from './verificationKernel.js';

type Pair = { from: string; to: string };
type Transition = Pair & { cutId?: string };

/** A lower model of required operations. Selecting cutId removes every service edge carrying it. */
export interface ProtectedRepairContract {
  version: 1;
  nodes: string[];
  edges: Transition[];
  required: Pair[];
  weights?: Record<string, number>;
}

type Leaf =
  | { kind: 'security-infeasible' }
  | { kind: 'split'; required: number; boundary: string[] }
  | { kind: 'bound'; certificate: RemediationOptimalityCertificate };

export interface ProtectedRepairResult {
  version: 1;
  status: 'optimal' | 'infeasible' | 'budget';
  selectedCutIds: string[] | null;
  cost: number | null;
  lowerBound: number;
  snapshotDigest: string;
  contractDigest: string;
  /** Search states represented by this run, including independently replayed states. */
  subproblems: number;
  /** States reused in this invocation. Absent means zero. */
  reusedSubproblems?: number;
  /** A prefix of deterministically ordered, edit-disjoint factors. */
  factors?: ProtectedRepairResult[];
  inputCoverage: 'complete' | 'partial' | 'unknown';
  proof: Array<{ keep: string[]; reason: Leaf }>;
  /** A proven lower bound for the entire problem on an interrupted search. */
  rootBound?: RemediationOptimalityCertificate;
}

function id(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}
function objectWithKeys(value: unknown, allowed: string[]): boolean {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).every((key) => allowed.includes(key))
  );
}
function key(ids: readonly string[]): string {
  return JSON.stringify(ids);
}
function outgoing(edges: Transition[]): Map<string, Transition[]> {
  const map = new Map<string, Transition[]>();
  for (const edge of edges) {
    let list = map.get(edge.from);
    if (!list) map.set(edge.from, (list = []));
    list.push(edge);
  }
  return map;
}
function reachable(adj: Map<string, Transition[]>, starts: string[], cut: Set<string>): Set<string> {
  const queue = [...starts];
  const seen = new Set(queue);
  for (let i = 0; i < queue.length; i++) {
    for (const e of adj.get(queue[i]) ?? []) {
      if ((e.cutId && cut.has(e.cutId)) || seen.has(e.to)) continue;
      seen.add(e.to);
      queue.push(e.to);
    }
  }
  return seen;
}

function compileProblem(graph: KernelGraphInput, contract: ProtectedRepairContract) {
  if (
    !objectWithKeys(contract, ['version', 'nodes', 'edges', 'required', 'weights']) ||
    contract.version !== 1 ||
    !Array.isArray(contract.nodes) ||
    !Array.isArray(contract.edges) ||
    !Array.isArray(contract.required)
  )
    throw new Error('Invalid protected-repair v1 contract');
  const nodeIds = new Set(graph.nodes.map((n) => n.id));
  if (nodeIds.size !== graph.nodes.length || [...nodeIds].some((n) => !id(n)))
    throw new Error('Invalid or duplicate security node');
  if (graph.nodes.some((n) => n.isEntryPoint && n.tierZero))
    throw new Error('Protected planning requires disjoint entry and target sets');
  const entries = graph.nodes.filter((n) => n.isEntryPoint).map((n) => n.id);
  const targets = graph.nodes.filter((n) => n.tierZero).map((n) => n.id);
  const edgeIds = new Set<string>();
  const available = new Set<string>();
  const unavailable = new Set<string>();
  const known = new Set<string>();
  const transitions: Transition[] = [];
  for (const e of graph.edges) {
    if (!id(e.id) || edgeIds.has(e.id) || !nodeIds.has(e.from) || !nodeIds.has(e.to))
      throw new Error('Invalid or duplicate security edge: ' + e.id);
    edgeIds.add(e.id);
    if (e.cutId) known.add(e.cutId);
    if (e.evidenceState === 'BLOCKED') continue;
    if (e.evidenceState !== undefined && !['PROVEN', 'POSSIBLE', 'UNKNOWN'].includes(e.evidenceState))
      throw new Error('Invalid security evidence: ' + e.id);
    if (e.cutId && e.remediable !== false) available.add(e.cutId);
    if (e.cutId && (e.patchAvailable === false || e.remediationCost === Infinity)) unavailable.add(e.cutId);
    transitions.push({ from: e.from, to: e.to, cutId: e.remediable !== false ? e.cutId : undefined });
  }
  for (const e of graph.blockedEdges ?? []) if (e.cutId) known.add(e.cutId);
  for (const label of unavailable) available.delete(label);

  const nodes = new Set(contract.nodes);
  if (nodes.size !== contract.nodes.length || [...nodes].some((n) => !id(n)))
    throw new Error('Invalid or duplicate service node');
  for (const [isEdge, items] of [
    [true, contract.edges],
    [false, contract.required],
  ] as const) {
    const seen = new Set<string>();
    for (const item of items) {
      if (
        !objectWithKeys(item, isEdge ? ['from', 'to', 'cutId'] : ['from', 'to']) ||
        !nodes.has(item.from) ||
        !nodes.has(item.to)
      )
        throw new Error('Invalid service endpoints or fields');
      const cut = (item as Transition).cutId;
      if (cut !== undefined && (!id(cut) || !known.has(cut)))
        throw new Error('Unknown service cutId: ' + cut);
      const tuple = JSON.stringify([item.from, item.to, cut ?? null]);
      if (seen.has(tuple)) throw new Error('Duplicate service edge or requirement: ' + tuple);
      seen.add(tuple);
    }
  }
  if (
    contract.weights !== undefined &&
    (!contract.weights || typeof contract.weights !== 'object' || Array.isArray(contract.weights))
  )
    throw new Error('Invalid weights object');
  const weights: Record<string, number> = Object.create(null);
  for (const label of available) weights[label] = 1;
  for (const [label, value] of Object.entries(contract.weights ?? {})) {
    if (!known.has(label) || !Number.isSafeInteger(value) || value <= 0)
      throw new Error('Invalid cost or unknown cutId: ' + label);
    if (available.has(label)) weights[label] = value;
  }
  if (Object.values(weights).reduce((s, w) => s + w, 0) > MAX_SAFE_TOTAL_COST)
    throw new Error('Total cost exceeds exact numeric domain');
  const security = outgoing(transitions);
  const service = outgoing(contract.edges);
  const contractDigest =
    'sha256:' +
    kernelSha256Hex(
      JSON.stringify([
        1,
        [...available].sort(),
        [...unavailable].sort(),
        [...nodes].sort(),
        contract.edges.map((e) => key([e.from, e.to, e.cutId ?? ''])).sort(),
        // Requirement order is part of the receipt because conflict nodes index this array.
        contract.required.map((r) => [r.from, r.to]),
        Object.entries(contract.weights ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
      ])
    );
  return {
    weights,
    available,
    unavailable: [...unavailable].sort(),
    service,
    security,
    entries,
    targets,
    contractDigest,
    snapshotDigest: computeKernelSnapshotDigest(graph),
  };
}

type Problem = ReturnType<typeof compileProblem>;
function isSeparated(p: Problem, cut: Set<string>): boolean {
  const seen = reachable(p.security, p.entries, cut);
  return p.targets.every((t) => !seen.has(t));
}

/** The reachable-side frontier is a valid negative clause: at least one of its labels must survive. */
function firstConflict(
  p: Problem,
  contract: ProtectedRepairContract,
  cut: Set<string>
): Extract<Leaf, { kind: 'split' }> | undefined {
  const sourceCache = new Map<string, Set<string>>();
  for (const [index, pair] of contract.required.entries()) {
    let side = sourceCache.get(pair.from);
    if (!side) sourceCache.set(pair.from, (side = reachable(p.service, [pair.from], cut)));
    if (side.has(pair.to)) continue;
    const boundary = new Set<string>();
    for (const from of side) {
      for (const e of p.service.get(from) ?? []) {
        if (!side.has(e.to) && e.cutId) boundary.add(e.cutId);
      }
    }
    return { kind: 'split', required: index, boundary: [...boundary].sort() };
  }
}

interface ProtectedRepairOptions {
  timeBudgetMs?: number;
  maxSubproblems?: number;
  signal?: AbortSignal;
  decompose?: boolean;
  /** Prior receipt to replay against the current graph and service contract. */
  previous?: ProtectedRepairResult;
}

export function solveProtectedRepair(
  graph: KernelGraphInput,
  contract: ProtectedRepairContract,
  options: ProtectedRepairOptions = {}
): ProtectedRepairResult {
  // A digest only identifies a candidate. Budget-limited parents can contain
  // useful completed children; no prior parent verdict or ordering is trusted.
  const proofs = new Map<string, ProtectedRepairResult>();
  const previous = options.previous;
  if (previous) {
    const candidates = Array.isArray(previous.factors) ? previous.factors : [previous];
    for (const child of candidates) {
      if (child && child.version === 1 && child.factors === undefined &&
          typeof child.snapshotDigest === 'string' && typeof child.contractDigest === 'string' &&
          (child.status === 'optimal' || child.status === 'infeasible')) {
        proofs.set(key([child.snapshotDigest, child.contractDigest]), child);
      }
    }
  }
  return solveWithPrevious(graph, contract, options, proofs);
}

function solveWithPrevious(
  graph: KernelGraphInput, contract: ProtectedRepairContract,
  options: ProtectedRepairOptions, proofs: ReadonlyMap<string, ProtectedRepairResult>
): ProtectedRepairResult {
  const ms = options.timeBudgetMs ?? 2500;
  const limit = options.maxSubproblems ?? 1000;
  if (!Number.isFinite(ms) || ms < 0 || !Number.isSafeInteger(limit) || limit < 0)
    throw new Error('Invalid protected-repair budget');
  const deadline = performance.now() + ms;
  const p = compileProblem(graph, contract);
  const result: ProtectedRepairResult = {
    version: 1,
    status: 'budget',
    cost: null,
    selectedCutIds: null,
    lowerBound: 0,
    snapshotDigest: p.snapshotDigest,
    contractDigest: p.contractDigest,
    subproblems: 0,
    proof: [],
    inputCoverage: !graph.parseCoverage ? 'unknown' : graph.parseCoverage.complete ? 'complete' : 'partial',
  };
  if (!ms || options.signal?.aborted || performance.now() >= deadline) return result;
  if (proofs.size) {
    const candidate = proofs.get(key([p.snapshotDigest, p.contractDigest]));
    if (candidate && verifyPreparedRepair(graph, contract, candidate, p).valid) {
      // Return an independent result. Mutating a previous receipt after the
      // call must not alter the proof attached to the new release.
      const reused = structuredClone(candidate);
      reused.reusedSubproblems = reused.subproblems;
      return reused;
    }
  }
  if (!limit && !proofs.size) return result;
  const factors = options.decompose === false ? [] : splitProtectedProblem(graph, contract);
  if (factors.length) {
    result.factors = [];
    for (const factor of factors) {
      const remaining = deadline - performance.now();
      const searched = result.subproblems - (result.reusedSubproblems ?? 0);
      if (remaining <= 0 || (searched >= limit && !proofs.size) || options.signal?.aborted) break;
      const child = solveWithPrevious(factor.graph, factor.contract, {
        timeBudgetMs: remaining,
        maxSubproblems: limit - searched,
        signal: options.signal,
        decompose: false,
      }, proofs);
      result.factors.push(child);
      result.subproblems += child.subproblems;
      if (child.reusedSubproblems) {
        result.reusedSubproblems = (result.reusedSubproblems ?? 0) + child.reusedSubproblems;
      }
      if (child.status === 'infeasible') {
        result.status = 'infeasible';
        result.lowerBound = 0;
        return result;
      }
      result.lowerBound += child.lowerBound;
    }
    if (result.factors.length === factors.length && result.factors.every((c) => c.cost !== null)) {
      result.selectedCutIds = result.factors.flatMap((c) => c.selectedCutIds!).sort();
      result.cost = result.factors.reduce((sum, c) => sum + c.cost!, 0);
      if (result.factors.every((c) => c.status === 'optimal')) result.status = 'optimal';
    }
    return result;
  }
  const pending: string[][] = [[]];
  const queued = new Set<string>(['[]']);
  while (pending.length) {
    const remaining = deadline - performance.now();
    if (remaining <= 0 || result.subproblems >= limit || options.signal?.aborted) {
      result.proof = [];
      return result;
    }
    const keep = pending.pop()!;
    result.subproblems++;
    const kept = new Set(keep);
    const allOtherEdits = new Set([...p.available].filter((c) => !kept.has(c)));
    if (!isSeparated(p, allOtherEdits)) {
      result.proof.push({ keep, reason: { kind: 'security-infeasible' } });
      continue;
    }
    const baselineConflict = keep.length === 0 ? firstConflict(p, contract, new Set()) : undefined;
    if (baselineConflict) {
      result.proof.push({ keep, reason: baselineConflict });
      continue;
    }
    const relaxed = solveCertifyingOptimalCut(graph, {
      objective: 'min-cost',
      cutWeights: p.weights,
      excludedCutIds: [...p.unavailable, ...keep],
      projectionMode: 'upper',
      timeBudgetMs: Math.max(0, deadline - performance.now()),
      signal: options.signal,
    });
    if (relaxed.domainErrors?.length || relaxed.invalidGraphErrors?.length)
      throw new Error([...(relaxed.domainErrors ?? []), ...(relaxed.invalidGraphErrors ?? [])].join('; '));
    const cert = relaxed.certificate;
    const cut = new Set(relaxed.selectedCutIds);
    const complete = cert.incumbentCompleted && cert.zeroResidualAchieved && isSeparated(p, cut);
    const conflict = complete ? firstConflict(p, contract, cut) : undefined;
    if (complete && !conflict && (result.cost === null || cert.verifiedCost < result.cost)) {
      result.selectedCutIds = [...cut].sort();
      result.cost = cert.verifiedCost;
    }
    if (!cert.provenOptimal || !cert.separationCertificate || !complete) {
      result.proof = [];
      return result;
    }
    if (!keep.length) {
      result.lowerBound = cert.verifiedCost;
      result.rootBound = cert;
    }
    if (!conflict || (result.cost !== null && cert.verifiedCost >= result.cost)) {
      result.proof.push({ keep, reason: { kind: 'bound', certificate: cert } });
      continue;
    }
    result.proof.push({ keep, reason: conflict });
    for (const label of conflict.boundary) {
      const child = [...keep, label].sort();
      const childKey = key(child);
      if (!queued.has(childKey)) {
        queued.add(childKey);
        pending.push(child);
      }
    }
  }
  result.status = result.cost === null ? 'infeasible' : 'optimal';
  result.lowerBound = result.cost ?? 0;
  delete result.rootBound;
  return result;
}

/** Replay without calling either planner. The caller supplies the trusted graph and contract. */
export function verifyProtectedRepair(
  graph: KernelGraphInput,
  contract: ProtectedRepairContract,
  result: ProtectedRepairResult
): { valid: boolean; errors: string[] } {
  try {
    return verifyPreparedRepair(graph, contract, result, compileProblem(graph, contract));
  } catch (error) {
    return { valid: false, errors: [error instanceof Error ? error.message : String(error)] };
  }
}

function verifyPreparedRepair(
  graph: KernelGraphInput, contract: ProtectedRepairContract, result: ProtectedRepairResult, p: Problem
): { valid: boolean; errors: string[] } {
  try {
    const reject = (message: string): never => {
      throw new Error(message);
    };
    const coverage = !graph.parseCoverage ? 'unknown' : graph.parseCoverage.complete ? 'complete' : 'partial';
    if (
      !result ||
      result.inputCoverage !== coverage ||
      result.version !== 1 ||
      !['optimal', 'infeasible', 'budget'].includes(result.status) ||
      result.snapshotDigest !== p.snapshotDigest ||
      result.contractDigest !== p.contractDigest ||
      !Number.isSafeInteger(result.lowerBound) ||
      result.lowerBound < 0
    )
      reject('Receipt scope, version, or bound mismatch');
    if (
      !Number.isSafeInteger(result.subproblems) ||
      result.subproblems < 0 ||
      !Array.isArray(result.proof) ||
      (result.rootBound !== undefined && result.status !== 'budget')
    )
      reject('Invalid proof envelope');
    const reused = result.reusedSubproblems === undefined ? 0 : result.reusedSubproblems;
    if (!Number.isSafeInteger(reused) || reused < 0 || reused > result.subproblems ||
        (result.factors === undefined && reused !== 0 && (result.status === 'budget' || reused !== result.subproblems))) {
      reject('Invalid replay count');
    }
    if (result.selectedCutIds !== null) {
      if (!Array.isArray(result.selectedCutIds)) reject('Invalid incumbent');
      const cut = new Set(result.selectedCutIds);
      if (
        cut.size !== result.selectedCutIds.length ||
        [...cut].some((c) => !p.available.has(c)) ||
        result.cost !== [...cut].reduce((s, c) => s + p.weights[c], 0) ||
        result.lowerBound > result.cost! ||
        !isSeparated(p, cut) ||
        firstConflict(p, contract, cut)
      )
        reject('Incumbent cost, separation, or required reachability failed');
    } else if (result.cost !== null) reject('Cost without incumbent');
    const verifyBound = (cert: RemediationOptimalityCertificate, keep: string[]): number => {
      const checked = verifySecurityCertificate(graph, cert, {
        cutWeights: p.weights,
        excludedCutIds: [...p.unavailable, ...keep],
        projectionMode: 'upper',
        objective: 'min-cost',
        requireOptimality: true,
        requireSeparationCertificate: true,
        exactDualUnits: true,
      });
      if (
        !checked.valid ||
        checked.verifiedResidualPairs !== 0 ||
        !Number.isSafeInteger(checked.recomputedCost)
      )
        reject('Invalid relaxation proof: ' + checked.errors.join('; '));
      return checked.recomputedCost;
    };
    if (result.factors !== undefined) {
      const parts = splitProtectedProblem(graph, contract);
      if (
        !Array.isArray(result.factors) ||
        !parts.length ||
        result.factors.length > parts.length ||
        result.proof.length ||
        result.rootBound
      )
        reject('Invalid decomposition');
      let lower = 0;
      const cuts: string[] = [];
      for (const [i, child] of result.factors.entries()) {
        if (child.factors !== undefined) reject('Unexpected nested decomposition');
        const verdict = verifyProtectedRepair(parts[i].graph, parts[i].contract, child);
        if (!verdict.valid) reject('Invalid component: ' + verdict.errors.join('; '));
        lower += child.lowerBound;
        if (child.selectedCutIds !== null) cuts.push(...child.selectedCutIds);
      }
      if (result.subproblems !== result.factors.reduce((sum, c) => sum + c.subproblems, 0) ||
          reused !== result.factors.reduce((sum, c) => sum + (c.reusedSubproblems ?? 0), 0))
        reject('Invalid component count');
      const impossible = result.factors.some((c) => c.status === 'infeasible');
      const finished = result.factors.length === parts.length;
      const solved = finished && result.factors.every((c) => c.status === 'optimal');
      const havePlan = !impossible && finished && result.factors.every((c) => c.cost !== null);
      if (
        result.status !== (impossible ? 'infeasible' : solved ? 'optimal' : 'budget') ||
        result.lowerBound !== (impossible ? 0 : lower) ||
        (havePlan
          ? JSON.stringify(result.selectedCutIds) !== key(cuts.sort())
          : result.selectedCutIds !== null)
      )
        reject('Inconsistent component aggregation');
      return { valid: true, errors: [] };
    }
    if (result.status === 'budget') {
      if (
        result.proof.length ||
        (!result.rootBound && result.lowerBound > 0) ||
        (result.rootBound && verifyBound(result.rootBound, []) < result.lowerBound)
      )
        reject('Unproven timeout bound or unrelated proof nodes');
      return { valid: true, errors: [] };
    }
    if (
      result.status === 'optimal'
        ? result.cost === null || result.cost !== result.lowerBound
        : result.cost !== null || result.lowerBound !== 0
    )
      reject('Invalid final status');
    const records = new Map(result.proof.map((row) => [key(row.keep), row.reason]));
    if (records.size !== result.proof.length || records.size !== result.subproblems)
      reject('Invalid proof state count');
    const todo: string[][] = [[]];
    const visited = new Set<string>();
    while (todo.length) {
      const keep = todo.pop()!;
      const state = key(keep);
      if (visited.has(state)) continue;
      visited.add(state);
      const leaf = records.get(state);
      if (!leaf) throw new Error('Missing branch proof');
      const kept = new Set(keep);
      if (leaf.kind === 'security-infeasible') {
        if (isSeparated(p, new Set([...p.available].filter((c) => !kept.has(c)))))
          reject('Invalid immutable path claim');
      } else if (leaf.kind === 'bound') {
        if (result.cost === null || verifyBound(leaf.certificate, keep) < result.cost)
          reject('Insufficient leaf lower bound');
      } else if (leaf.kind === 'split') {
        const pair = contract.required[leaf.required];
        if (!Number.isInteger(leaf.required) || !pair || !Array.isArray(leaf.boundary))
          reject('Invalid protected requirement');
        const boundary = new Set(leaf.boundary);
        if (
          boundary.size !== leaf.boundary.length ||
          [...boundary].some((c) => !p.available.has(c) || kept.has(c)) ||
          reachable(p.service, [pair.from], boundary).has(pair.to)
        )
          reject('Invalid service disconnection proof');
        for (const c of boundary) todo.push([...keep, c].sort());
      } else reject('Invalid proof rule');
    }
    if (visited.size !== records.size) reject('Extraneous proof state');
    return { valid: true, errors: [] };
  } catch (error) {
    return { valid: false, errors: [error instanceof Error ? error.message : String(error)] };
  }
}
