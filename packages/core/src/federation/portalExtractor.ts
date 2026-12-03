import type {
  AssetLabel,
  AttackEdgeKind,
  AttackLayer,
  CompiledGraph,
  GraphEdge,
  GraphNode,
  PortalNodeRef,
  PortalSummaryEdge,
  RelateDriver,
  RemediationKind,
  Severity,
  ShardPortalSummary,
} from '../model/types.js';
import { CYPHER_QUERIES } from '../cypher/queries.js';
import { solveCertifyingOptimalCut } from '../engine/certifyingOptimizer.js';

const US = '\x1f';
const KUBECONFIG_SECRET_RE = /kubeconfig|remote[-_]?cluster|cluster[-_]?admin[-_]?cert|cross[-_]?cluster/i;

const DEFAULT_REMEDIATION_COSTS: Record<RemediationKind, number> = {
  'disable-automount': 1.5,
  'narrow-role-rule': 2.0,
  'remove-binding': 2.0,
  'pin-irsa-trust': 2.5,
  'pin-cicd-oidc': 2.5,
  'pin-wif-condition': 2.5,
  'harden-cicd': 2.5,
  'harden-gitops': 2.5,
  'harden-cloud-data': 2.5,
  'enforce-idp-mfa': 2.0,
  'restrict-cloud-scp-boundary': 2.5,
  'apply-istio-authz': 3.0,
  'enforce-istio-mtls': 3.0,
  'apply-cilium-l7-policy': 3.0,
  'code-refactor-vuln-call': 3.0,
  'apply-network-policy': 4.0,
  'enforce-psa': 4.0,
  'enforce-runtime-mac': 4.0,
  'upgrade-package': 4.0,
  'upgrade-base-image': 5.0,
  'harden-workload': 6.0,
  'least-privilege-cloud-iam': 6.0,
  'upgrade-node-runtime': 10.0,
  'restrict-ingress': 30.0,
  'isolate-node': 40.0,
};

/** Shared federation remediability predicate (strict parity across extractor, super-graph, and hierarchy). */
export const isEdgeRemediable = (e: {
  remediable?: boolean;
  patchAvailable?: boolean;
}): boolean => e.remediable !== false && e.patchAvailable !== false;

// Identical unbounded `-+` Cypher 25 queries for BOTH writable (:Portal) and read-only (parameterized)
// shard extraction so disk/read-only and writable paths maintain 100% hop-depth parity with zero 10/12-hop caps!
const WRITABLE_PORTAL_OUT_QUERY = `
MATCH (p:Portal)
WHERE EXISTS { ()-[:ATTACK]->(p) }
MATCH path = ANY SHORTEST (p)<-[:ATTACK]-+(e:AttackEntry)
WHERE e.id <> p.id
RETURN
  e.id AS fromId,
  e.internetExposed AS internetExposed,
  e.namespace AS namespace,
  p.id AS toId,
  length(path) AS hopWeight,
  [r IN relationships(path) | r.id] AS witnessEdgeIds,
  [r IN relationships(path) WHERE r.remediable = true AND coalesce(r.patchAvailable, true) <> false | r.cutId] AS pathCutIds`.trim();

const WRITABLE_PORTAL_IN_QUERY = `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH path = ANY SHORTEST (tz)<-[:ATTACK]-+(p:Portal)
WHERE p.id <> tz.id
RETURN
  p.id AS fromId,
  tz.id AS toId,
  tz.name AS targetName,
  length(path) AS hopWeight,
  [r IN relationships(path) | r.id] AS witnessEdgeIds,
  [r IN relationships(path) WHERE r.remediable = true AND coalesce(r.patchAvailable, true) <> false | r.cutId] AS pathCutIds`.trim();

const WRITABLE_PORTAL_BRIDGE_QUERY = `
MATCH (pOut:Portal)
WHERE EXISTS { ()-[:ATTACK]->(pOut) }
MATCH path = ANY SHORTEST (pOut)<-[:ATTACK]-+(pIn:Portal)
WHERE pIn.id <> pOut.id
RETURN
  pIn.id AS fromId,
  pOut.id AS toId,
  length(path) AS hopWeight,
  [r IN relationships(path) | r.id] AS witnessEdgeIds,
  [r IN relationships(path) WHERE r.remediable = true AND coalesce(r.patchAvailable, true) <> false | r.cutId] AS pathCutIds`.trim();

const READONLY_PORTAL_OUT_QUERY = `
UNWIND $portalIds AS pid
MATCH (p:Asset {id: pid})
WHERE EXISTS { ()-[:ATTACK]->(p) }
MATCH path = ANY SHORTEST (p)<-[:ATTACK]-+(e:AttackEntry)
WHERE e.id <> p.id
RETURN
  e.id AS fromId,
  e.internetExposed AS internetExposed,
  e.namespace AS namespace,
  p.id AS toId,
  length(path) AS hopWeight,
  [r IN relationships(path) | r.id] AS witnessEdgeIds,
  [r IN relationships(path) WHERE r.remediable = true AND coalesce(r.patchAvailable, true) <> false | r.cutId] AS pathCutIds`.trim();

const READONLY_PORTAL_IN_QUERY = `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH path = ANY SHORTEST (tz)<-[:ATTACK]-+(p:Asset)
WHERE p.id IN $portalIds AND p.id <> tz.id
RETURN
  p.id AS fromId,
  tz.id AS toId,
  tz.name AS targetName,
  length(path) AS hopWeight,
  [r IN relationships(path) | r.id] AS witnessEdgeIds,
  [r IN relationships(path) WHERE r.remediable = true AND coalesce(r.patchAvailable, true) <> false | r.cutId] AS pathCutIds`.trim();

const READONLY_PORTAL_BRIDGE_QUERY = `
UNWIND $portalIds AS outId
MATCH (pOut:Asset {id: outId})
WHERE EXISTS { ()-[:ATTACK]->(pOut) }
MATCH path = ANY SHORTEST (pOut)<-[:ATTACK]-+(pIn:Asset)
WHERE pIn.id IN $portalIds AND pIn.id <> pOut.id
RETURN
  pIn.id AS fromId,
  pOut.id AS toId,
  length(path) AS hopWeight,
  [r IN relationships(path) | r.id] AS witnessEdgeIds,
  [r IN relationships(path) WHERE r.remediable = true AND coalesce(r.patchAvailable, true) <> false | r.cutId] AS pathCutIds`.trim();

const CHECK_SINGLE_PAIR_QUERY = `
MATCH (a:Asset {id: $fromId})
MATCH (b:Asset {id: $toId})
MATCH p = ANY SHORTEST (a)-[:ATTACK]->+(b)
RETURN length(p) AS hops
LIMIT 1`.trim();

export interface ExtractShardPortalOptions {
  /**
   * Verify each candidate cutId individually so shard-internal multi-path fallback
   * detours are NEVER falsely marked broken by a single cut (Resolution C10b, default: true).
   */
  verifyExactSingleCuts?: boolean;
  /** Optional preloaded CompiledGraph to avoid round-tripping loadAllNodesPacked/loadAllEdgesPacked. */
  preloadedGraph?: CompiledGraph;
  /** Optional extra asset IDs to explicitly treat as boundary portals in this shard. */
  extraPortalIds?: string[];
  /** Include non-internet internal entries in PORTAL_OUT summaries (default: true). */
  includeInternalEntries?: boolean;
}

/**
 * Classifies canonical cross-boundary portal vertices in a cluster/account shard:
 * - CloudRole ARNs / cloud workload identities (`cloud-iam`)
 * - Container registry push/pull targets (`registry`)
 * - GitOps / CI/CD code repositories (`gitops-repo`)
 * - Shared data assets (S3/RDS/KMS/SecretsManager) (`data-asset`)
 * - Cross-cluster kubeconfig / cloud-credential Secrets (`kubeconfig-secret`)
 * - Explicit ClusterPortal nodes or nodes flagged `isPortal: true` (`cluster-portal`)
 */
export function detectShardPortals(nodes: GraphNode[], edges: GraphEdge[]): PortalNodeRef[] {
  const cloudCredSecretIds = new Set<string>();
  for (const e of edges) {
    if (e.kind === 'SECRET_READ_CLOUD_CREDS') {
      cloudCredSecretIds.add(e.from);
      cloudCredSecretIds.add(e.to);
    }
  }

  const seen = new Map<string, PortalNodeRef>();

  for (const n of nodes) {
    if (n.tierZero || n.id === 'entry:internet') continue;

    let portalKind: PortalNodeRef['portalKind'] | null = null;
    if (n.label === 'CloudRole') {
      portalKind = 'cloud-iam';
    } else if (n.label === 'RegistryImage') {
      portalKind = 'registry';
    } else if (n.label === 'CodeRepo') {
      portalKind = 'gitops-repo';
    } else if (n.label === 'DataAsset') {
      portalKind = 'data-asset';
    } else if (n.label === 'Secret') {
      const meta = n.metadata ?? {};
      const isCrossClusterSecret =
        meta.isKubeconfig === true ||
        meta.crossCluster === true ||
        meta.looksLikeCloudCred === true ||
        cloudCredSecretIds.has(n.id) ||
        KUBECONFIG_SECRET_RE.test(`${n.name} ${n.summary} ${String(meta.secretType ?? '')}`);
      if (isCrossClusterSecret) {
        portalKind = 'kubeconfig-secret';
      }
    } else if (n.label === 'ClusterPortal' || n.isPortal === true) {
      portalKind = 'cluster-portal';
    }

    if (portalKind && !seen.has(n.id)) {
      seen.set(n.id, {
        id: n.id,
        label: n.label,
        kind: n.kind,
        name: n.name,
        portalKind,
      });
    }
  }

  return [...seen.values()].sort((a, b) => a.id.localeCompare(b.id));
}

function edgeUnitCost(e: GraphEdge): number {
  if (!isEdgeRemediable(e)) return Number.POSITIVE_INFINITY;
  if (typeof e.remediationCost === 'number' && Number.isFinite(e.remediationCost) && e.remediationCost > 0) {
    return e.remediationCost;
  }
  if (e.remediationKind !== 'none' && e.remediationKind in DEFAULT_REMEDIATION_COSTS) {
    return DEFAULT_REMEDIATION_COSTS[e.remediationKind];
  }
  return 4.0;
}

/**
 * Exact UNBOUNDED directed reachability check on the shard's complete `:ATTACK` adjacency map
 * when all REMEDIABLE edges (`isEdgeRemediable(e)`) belonging to `excludedCuts` are removed.
 * Non-remediable or unpatched (`patchAvailable === false`) edges NEVER disappear under a cut!
 */
function isReachableWithoutCuts(
  adj: Map<string, GraphEdge[]>,
  fromId: string,
  toId: string,
  excludedCuts: ReadonlySet<string>
): boolean {
  if (fromId === toId) return true;
  const visited = new Set<string>([fromId]);
  const queue: string[] = [fromId];
  for (let qi = 0; qi < queue.length; qi++) {
    const u = queue[qi];
    const outs = adj.get(u);
    if (!outs) continue;
    for (const e of outs) {
      if (isEdgeRemediable(e) && e.cutId && excludedCuts.has(e.cutId)) continue;
      if (e.to === toId) return true;
      if (!visited.has(e.to)) {
        visited.add(e.to);
        queue.push(e.to);
      }
    }
  }
  return false;
}

/**
 * Exact UNBOUNDED directed reachability check when all REMEDIABLE edges belonging to `excludedCutId`
 * are removed (zero hop cutoff — a 13-hop or 200-hop fallback detour can NEVER be missed!).
 */
function isReachableWithoutCut(
  adj: Map<string, GraphEdge[]>,
  fromId: string,
  toId: string,
  excludedCutId: string
): boolean {
  return isReachableWithoutCuts(adj, fromId, toId, new Set([excludedCutId]));
}

/**
 * Checks whether `toId` is reachable from `fromId` using ONLY permanent (non-remediable / unpatched)
 * edges, proving infeasibility (zero remediable cut set can ever separate the pair).
 */
function isReachableViaPermanentEdgesOnly(
  corridorNodes: ReadonlySet<string>,
  adj: Map<string, GraphEdge[]>,
  fromId: string,
  toId: string
): boolean {
  if (fromId === toId) return true;
  const visited = new Set<string>([fromId]);
  const queue: string[] = [fromId];
  for (let qi = 0; qi < queue.length; qi++) {
    const u = queue[qi];
    const outs = adj.get(u);
    if (!outs) continue;
    for (const e of outs) {
      if (!corridorNodes.has(e.to)) continue;
      if (isEdgeRemediable(e) && e.cutId && e.cutId !== 'none') continue;
      if (e.to === toId) return true;
      if (!visited.has(e.to)) {
        visited.add(e.to);
        queue.push(e.to);
      }
    }
  }
  return false;
}

export type MinCutBoundKind = 'exact' | 'upper-bound' | 'infeasible' | 'incomplete';

export interface ShardPairMinCutResult {
  cost: number;
  /**
   * - `'exact'`: proven optimal by the label-aware solver (shared cutIds paid once)
   * - `'upper-bound'`: independently verified feasible cut set after solver budget timeout
   * - `'infeasible'`: permanent (unremediable / unpatched) path connects `(fromId -> toId)`
   * - `'incomplete'`: solver budget exhausted with no verified feasible cut set
   */
  bound: MinCutBoundKind;
  selectedCutIds: string[];
}

function computeDinicVerifiedUpperBound(
  corridorNodeIds: Set<string>,
  adj: Map<string, GraphEdge[]>,
  cutCosts: Map<string, number>,
  fromId: string,
  toId: string
): { cost: number; selectedCutIds: string[] } {
  const SCALE = 10;
  const INF = 1_000_000_000;
  const idToIdx = new Map<string, number>();
  for (const id of corridorNodeIds) {
    idToIdx.set(id, idToIdx.size);
  }
  const n = idToIdx.size;
  const s = idToIdx.get(fromId);
  const t = idToIdx.get(toId);
  if (s === undefined || t === undefined) {
    return { cost: Number.POSITIVE_INFINITY, selectedCutIds: [] };
  }

  interface DinicEdge {
    to: number;
    rev: number;
    cap: number;
  }
  const graph: DinicEdge[][] = Array.from({ length: n }, () => []);
  const pairCutMap: Array<Array<{ to: number; inf: boolean; cuts: string[] }>> = Array.from(
    { length: n },
    () => []
  );
  const addFlowEdge = (u: number, v: number, cap: number): void => {
    graph[u].push({ to: v, rev: graph[v].length, cap });
    graph[v].push({ to: u, rev: graph[u].length - 1, cap: 0 });
  };

  for (const [uId, uIdx] of idToIdx.entries()) {
    const outs = adj.get(uId);
    if (!outs) continue;
    const perTarget = new Map<number, { inf: boolean; cuts: Set<string> }>();
    for (const e of outs) {
      const vIdx = idToIdx.get(e.to);
      if (vIdx === undefined) continue;
      let rec = perTarget.get(vIdx);
      if (!rec) {
        rec = { inf: false, cuts: new Set() };
        perTarget.set(vIdx, rec);
      }
      const c = edgeUnitCost(e);
      if (!Number.isFinite(c) || !e.cutId || e.cutId === 'none') {
        rec.inf = true;
      } else if (!rec.inf) {
        rec.cuts.add(e.cutId);
      }
    }
    for (const [vIdx, rec] of perTarget.entries()) {
      if (rec.inf) {
        addFlowEdge(uIdx, vIdx, INF);
        pairCutMap[uIdx].push({ to: vIdx, inf: true, cuts: [] });
      } else {
        let capScaled = 0;
        const cutsArr = [...rec.cuts];
        for (const cid of cutsArr) {
          const c = cutCosts.get(cid) ?? 4.0;
          if (!Number.isFinite(c)) {
            capScaled = INF;
            break;
          }
          capScaled = Math.min(INF, capScaled + Math.max(1, Math.round(c * SCALE)));
        }
        addFlowEdge(uIdx, vIdx, capScaled);
        pairCutMap[uIdx].push({ to: vIdx, inf: capScaled >= INF, cuts: cutsArr });
      }
    }
  }

  const level = new Int32Array(n);
  const ptr = new Int32Array(n);
  const bfsQueue = new Int32Array(n);

  const bfsLevel = (): boolean => {
    level.fill(-1);
    level[s] = 0;
    let head = 0;
    let tail = 0;
    bfsQueue[tail++] = s;
    while (head < tail) {
      const u = bfsQueue[head++];
      for (const e of graph[u]) {
        if (e.cap > 0 && level[e.to] === -1) {
          level[e.to] = level[u] + 1;
          bfsQueue[tail++] = e.to;
        }
      }
    }
    return level[t] !== -1;
  };

  const dfsPush = (u: number, pushed: number): number => {
    if (pushed === 0 || u === t) return pushed;
    const edgesU = graph[u];
    for (; ptr[u] < edgesU.length; ptr[u]++) {
      const e = edgesU[ptr[u]];
      if (level[e.to] !== level[u] + 1 || e.cap <= 0) continue;
      const tr = dfsPush(e.to, Math.min(pushed, e.cap));
      if (tr > 0) {
        e.cap -= tr;
        graph[e.to][e.rev].cap += tr;
        return tr;
      }
    }
    return 0;
  };

  let flow = 0;
  while (flow < INF && bfsLevel()) {
    ptr.fill(0);
    while (true) {
      const pushed = dfsPush(s, INF - flow);
      if (pushed === 0) break;
      flow += pushed;
      if (flow >= INF) break;
    }
  }

  if (flow >= INF) {
    return { cost: Number.POSITIVE_INFINITY, selectedCutIds: [] };
  }

  // Extract explicit s-t min-cut partition from residual graph (`level[u] !== -1 && level[v] === -1`)
  bfsLevel();
  const cutSet = new Set<string>();
  for (let u = 0; u < n; u++) {
    if (level[u] === -1) continue;
    for (const pe of pairCutMap[u]) {
      if (level[pe.to] !== -1) continue;
      if (pe.inf || pe.cuts.length === 0) {
        return { cost: Number.POSITIVE_INFINITY, selectedCutIds: [] };
      }
      for (const cid of pe.cuts) cutSet.add(cid);
    }
  }

  const selectedCutIds = [...cutSet].sort();
  if (selectedCutIds.length === 0) {
    return { cost: Number.POSITIVE_INFINITY, selectedCutIds: [] };
  }
  // Independently verify the extracted cut set severs `(fromId -> toId)` under `isEdgeRemediable`
  if (isReachableWithoutCuts(adj, fromId, toId, cutSet)) {
    return { cost: Number.POSITIVE_INFINITY, selectedCutIds: [] };
  }

  // Compute exact deduplicated label cost of the verified feasible cut set
  let totalCost = 0;
  for (const cid of selectedCutIds) {
    const c = cutCosts.get(cid) ?? 4.0;
    if (!Number.isFinite(c)) {
      return { cost: Number.POSITIVE_INFINITY, selectedCutIds: [] };
    }
    totalCost += c;
  }
  return { cost: Number(totalCost.toFixed(2)), selectedCutIds };
}

/**
 * Computes the EXACT label-aware minimum-cost s-t cut on the unbounded `(fromId -> toId)`
 * corridor using Shear's certifying Branch-and-Cut optimizer (`solveCertifyingOptimalCut`) so
 * shared `cutId` labels across parallel branches are paid ONCE (never overpriced by edge-capacity
 * Dinic max-flow).
 *
 * Strict soundness guarantees on budget exhaustion / timeout:
 * - Only accepts an optimizer incumbent if `incumbentCompleted && unboundedReachabilityCertified &&
 *   residualReachablePairs === 0` AND independently verified under `isEdgeRemediable`.
 * - Only accepts `dinic` or `exactSingleCutIds` upper bounds when backed by independently verified
 *   feasible selected cuts.
 * - Never returns `cost: 0` with empty `selectedCutIds` on a reachable pair; returns
 *   `{ cost: Infinity, bound: 'incomplete' | 'infeasible', selectedCutIds: [] }` instead.
 */
export function computeShardPairLabelMinCut(
  adj: Map<string, GraphEdge[]>,
  cutCosts: Map<string, number>,
  fromId: string,
  toId: string,
  exactSingleCutIds: string[] = [],
  options?: { timeoutMs?: number; maxBranchNodes?: number; signal?: AbortSignal }
): ShardPairMinCutResult {
  if (fromId === toId) {
    return { cost: Number.POSITIVE_INFINITY, bound: 'infeasible', selectedCutIds: [] };
  }

  // 1. Exact UNBOUNDED forward reachability from `fromId`
  const fwdVisited = new Set<string>([fromId]);
  const revAdj = new Map<string, string[]>();
  const q: string[] = [fromId];
  for (let qi = 0; qi < q.length; qi++) {
    const u = q[qi];
    const outs = adj.get(u);
    if (!outs) continue;
    for (const e of outs) {
      let preds = revAdj.get(e.to);
      if (!preds) {
        preds = [];
        revAdj.set(e.to, preds);
      }
      preds.push(u);
      if (!fwdVisited.has(e.to)) {
        fwdVisited.add(e.to);
        q.push(e.to);
      }
    }
  }
  if (!fwdVisited.has(toId)) {
    return { cost: 0, bound: 'exact', selectedCutIds: [] };
  }

  // 2. Exact UNBOUNDED backward reachability from `toId` inside `fwdVisited` -> compact s-t corridor
  const corridorNodes = new Set<string>([toId]);
  const bq: string[] = [toId];
  for (let qi = 0; qi < bq.length; qi++) {
    const v = bq[qi];
    const preds = revAdj.get(v);
    if (!preds) continue;
    for (const u of preds) {
      if (fwdVisited.has(u) && !corridorNodes.has(u)) {
        corridorNodes.add(u);
        bq.push(u);
      }
    }
  }

  const corridorEdges: GraphEdge[] = [];
  const subCutWeights: Record<string, number> = {};
  const remediableCutIds = new Set<string>();
  let anyUnremediableEdge = false;

  for (const u of corridorNodes) {
    const outs = adj.get(u);
    if (!outs) continue;
    for (const e of outs) {
      if (!corridorNodes.has(e.to)) continue;
      corridorEdges.push(e);
      const c = edgeUnitCost(e);
      if (!isEdgeRemediable(e) || !Number.isFinite(c) || !e.cutId || e.cutId === 'none') {
        anyUnremediableEdge = true;
      } else {
        remediableCutIds.add(e.cutId);
        const mappedCost = cutCosts.get(e.cutId) ?? c;
        if (Number.isFinite(mappedCost) && mappedCost > 0) {
          if (subCutWeights[e.cutId] === undefined || mappedCost < subCutWeights[e.cutId]) {
            subCutWeights[e.cutId] = mappedCost;
          }
        }
      }
    }
  }

  // Fast exact infeasibility check: if a permanent (unremediable / unpatched) path connects fromId -> toId
  if (anyUnremediableEdge && isReachableViaPermanentEdgesOnly(corridorNodes, adj, fromId, toId)) {
    return { cost: Number.POSITIVE_INFINITY, bound: 'infeasible', selectedCutIds: [] };
  }
  if (remediableCutIds.size === 0) {
    return { cost: Number.POSITIVE_INFINITY, bound: 'infeasible', selectedCutIds: [] };
  }

  // O(1) exact fast path when only 1 remediable cut exists on the corridor and it breaks the pair
  if (remediableCutIds.size === 1) {
    const onlyCut = [...remediableCutIds][0];
    if (!isReachableWithoutCuts(adj, fromId, toId, new Set([onlyCut]))) {
      const c = subCutWeights[onlyCut] ?? cutCosts.get(onlyCut) ?? 4.0;
      return Number.isFinite(c)
        ? { cost: Number(c.toFixed(2)), bound: 'exact', selectedCutIds: [onlyCut] }
        : { cost: Number.POSITIVE_INFINITY, bound: 'infeasible', selectedCutIds: [] };
    }
    return { cost: Number.POSITIVE_INFINITY, bound: 'infeasible', selectedCutIds: [] };
  }

  // 3. Invoke exact label-aware certifying Branch-and-Cut optimizer on the compact s-t corridor
  const subNodes: GraphNode[] = [];
  for (const id of corridorNodes) {
    subNodes.push({
      id,
      label: id === toId ? 'CrownJewel' : id === fromId ? 'EntryPoint' : 'Workload',
      kind: id === toId ? 'TierZero' : 'Asset',
      name: id,
      namespace: 'shard',
      tierZero: id === toId,
      isEntryPoint: id === fromId,
      internetExposed: id === 'entry:internet',
      riskScore: 50,
      summary: id,
      sourceFile: 'shard',
      sourceLine: 0,
      metadata: {},
    });
  }

  const timeoutMs = options?.timeoutMs ?? 250;
  const opt = solveCertifyingOptimalCut(
    { nodes: subNodes, edges: corridorEdges },
    {
      cutWeights: subCutWeights,
      timeoutMs,
      maxBranchNodes: options?.maxBranchNodes ?? 5000,
      ...(options?.signal ? { signal: options.signal } : {}),
    }
  );

  if (opt.irremediablePairs.length > 0) {
    return { cost: Number.POSITIVE_INFINITY, bound: 'infeasible', selectedCutIds: [] };
  }

  const optCert = opt.certificate;
  const optVerifiedFeasible =
    optCert.incumbentCompleted === true &&
    optCert.unboundedReachabilityCertified === true &&
    optCert.residualReachablePairs === 0 &&
    Number.isFinite(optCert.verifiedCost) &&
    opt.selectedCutIds.length > 0 &&
    !isReachableWithoutCuts(adj, fromId, toId, new Set(opt.selectedCutIds));

  if (optCert.provenOptimal && optVerifiedFeasible) {
    return {
      cost: Number(optCert.verifiedCost.toFixed(2)),
      bound: 'exact',
      selectedCutIds: opt.selectedCutIds,
    };
  }

  // Fallback upper bound when exact label-cut solver hit budget before closing optimality gap.
  // Accept ONLY independently verified feasible cut sets (NEVER unverified verifiedCost === 0!).
  let bestCandidate: { cost: number; selectedCutIds: string[] } | null = null;
  const considerCandidate = (cost: number, selectedCutIds: string[]) => {
    if (!Number.isFinite(cost) || selectedCutIds.length === 0) return;
    if (!bestCandidate || cost < bestCandidate.cost) {
      bestCandidate = { cost, selectedCutIds };
    }
  };

  if (optVerifiedFeasible) {
    considerCandidate(optCert.verifiedCost, opt.selectedCutIds);
  }

  for (const cid of exactSingleCutIds) {
    const c = subCutWeights[cid] ?? cutCosts.get(cid);
    if (c === undefined || !Number.isFinite(c)) continue;
    if (!isReachableWithoutCuts(adj, fromId, toId, new Set([cid]))) {
      considerCandidate(c, [cid]);
    }
  }

  // Run Dinic residual-cut extraction only when budget/signal permits
  const budgetExhaustedImmediate = timeoutMs <= 0 || Boolean(options?.signal?.aborted);
  if (!budgetExhaustedImmediate) {
    const dinicRes = computeDinicVerifiedUpperBound(corridorNodes, adj, cutCosts, fromId, toId);
    if (Number.isFinite(dinicRes.cost) && dinicRes.selectedCutIds.length > 0) {
      considerCandidate(dinicRes.cost, dinicRes.selectedCutIds);
    }
  }

  if (bestCandidate !== null) {
    const chosen = bestCandidate as { cost: number; selectedCutIds: string[] };
    return {
      cost: Number(chosen.cost.toFixed(2)),
      bound: 'upper-bound',
      selectedCutIds: chosen.selectedCutIds,
    };
  }

  return {
    cost: Number.POSITIVE_INFINITY,
    bound: 'incomplete',
    selectedCutIds: [],
  };
}

async function loadShardNodesAndEdges(driver: RelateDriver): Promise<{
  nodes: GraphNode[];
  edges: GraphEdge[];
}> {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const cutSpecMap = new Map<
    string,
    {
      remediationKind: RemediationKind | 'none';
      remediationTitle: string;
      remediationSummary: string;
      remediationPatch: string;
      resourceRef: string;
      baseCost?: number;
      patchAvailable: boolean;
      isVirtualPatch: boolean;
    }
  >();

  try {
    const specRes = await driver.query(CYPHER_QUERIES.loadAllCutSpecsPacked, { us: US });
    for (const r of specRes.rows) {
      const f = String(r.row ?? '').split(US);
      if (f.length < 10) continue;
      const parsedCost = Number(f[7]);
      cutSpecMap.set(f[0], {
        remediationKind: (f[1] || 'none') as RemediationKind | 'none',
        remediationTitle: f[2] ?? '',
        remediationSummary: f[3] ?? '',
        remediationPatch: f[4] ?? '',
        resourceRef: f[5] ?? '',
        baseCost: Number.isFinite(parsedCost) && parsedCost > 0 ? parsedCost : undefined,
        patchAvailable: f[8] !== '0',
        isVirtualPatch: f[9] === '1',
      });
    }
  } catch {
    // v1 store without :CutSpec nodes — fall back cleanly to inline edge properties
  }

  const nodeRes = await driver.query(CYPHER_QUERIES.loadAllNodesPacked, { us: US });
  for (const r of nodeRes.rows) {
    const f = String(r.row ?? '').split(US);
    if (f.length < 13) continue;
    let metadata: Record<string, string | number | boolean> = {};
    if (f[12] && f[12] !== '{}') {
      try {
        metadata = JSON.parse(f[12]);
      } catch {
        metadata = {};
      }
    }
    nodes.push({
      id: f[0],
      label: f[1] as AssetLabel,
      kind: f[2],
      name: f[3],
      namespace: f[4],
      tierZero: f[5] === '1',
      isEntryPoint: f[6] === '1',
      internetExposed: f[7] === '1',
      isPortal: metadata.isPortal === true ? true : undefined,
      riskScore: Number(f[8] || 0),
      summary: f[9],
      sourceFile: f[10],
      sourceLine: Number(f[11] || 0),
      metadata,
    });
  }

  const edgeRes = await driver.query(CYPHER_QUERIES.loadAllEdgesPacked, { us: US });
  for (const r of edgeRes.rows) {
    const f = String(r.row ?? '').split(US);
    if (f.length < 19) continue;
    const cutId = f[10];
    const spec = cutSpecMap.get(cutId);
    const inlineCost = f.length >= 20 ? Number(f[19]) : -1;
    const remediationCost =
      Number.isFinite(inlineCost) && inlineCost > 0 ? inlineCost : spec?.baseCost;

    edges.push({
      id: f[0],
      from: f[1],
      to: f[2],
      kind: f[3] as AttackEdgeKind,
      layer: f[4] as AttackLayer,
      technique: f[5],
      mitreId: f[6],
      severity: (f[7] || 'MEDIUM') as Severity,
      weight: Number(f[8] || 1),
      remediable: f[9] === '1',
      cutId,
      remediationKind:
        f[11] && f[11] !== 'none'
          ? (f[11] as RemediationKind)
          : (spec?.remediationKind ?? 'none'),
      remediationTitle: f[12] || spec?.remediationTitle || '',
      remediationSummary: f[13] || spec?.remediationSummary || '',
      remediationPatch: f[14] || spec?.remediationPatch || '',
      reason: f[15],
      sourceFile: f[16],
      sourceLine: Number(f[17] || 0),
      resourceRef: f[18] || spec?.resourceRef || '',
      remediationCost,
      patchAvailable: spec ? spec.patchAvailable : undefined,
      isVirtualPatch: spec ? spec.isVirtualPatch : undefined,
    });
  }

  return { nodes, edges };
}

function normalizeForwardEdges(
  rawEdgeIds: string[],
  rawCutIds: string[],
  fromId: string,
  edgeMap: Map<string, GraphEdge>
): { witnessEdgeIds: string[]; pathCutIds: string[] } {
  if (rawEdgeIds.length === 0) {
    return { witnessEdgeIds: [], pathCutIds: [...new Set(rawCutIds.filter(Boolean))] };
  }

  const firstEdge = edgeMap.get(rawEdgeIds[0]);
  const lastEdge = edgeMap.get(rawEdgeIds[rawEdgeIds.length - 1]);
  // Reverse-anchored queries return edges in reverse (target -> source) order unless firstEdge already starts at fromId
  const shouldReverse =
    firstEdge && firstEdge.from === fromId
      ? false
      : lastEdge && lastEdge.from === fromId
        ? true
        : true;

  const witnessEdgeIds = shouldReverse ? [...rawEdgeIds].reverse() : [...rawEdgeIds];

  // Prefer authoritative remediable cutIds hydrated from edgeMap (handles slim stores cleanly too)
  const seenCuts = new Set<string>();
  const pathCutIds: string[] = [];
  let hydratedAnyFromEdgeMap = false;

  for (const eid of witnessEdgeIds) {
    const e = edgeMap.get(eid);
    if (!e) continue;
    hydratedAnyFromEdgeMap = true;
    if (isEdgeRemediable(e) && e.cutId && e.cutId !== 'none' && !seenCuts.has(e.cutId)) {
      seenCuts.add(e.cutId);
      pathCutIds.push(e.cutId);
    }
  }

  if (!hydratedAnyFromEdgeMap && rawCutIds.length > 0) {
    const orderedCuts = shouldReverse ? [...rawCutIds].reverse() : rawCutIds;
    for (const cid of orderedCuts) {
      if (cid && !seenCuts.has(cid)) {
        seenCuts.add(cid);
        pathCutIds.push(cid);
      }
    }
  }

  return { witnessEdgeIds, pathCutIds };
}

/**
 * Compresses a single cluster/account Relate shard into an exact Portal Summary
 * (`PORTAL_OUT`, `PORTAL_IN`, `PORTAL_BRIDGE`), preserving shortest hop weights,
 * verified `exactSingleCutIds[]` (Resolution C10b), and Dinic-computed `minCutCost`.
 */
export async function extractShardPortalSummary(
  driver: RelateDriver,
  shardId: string,
  storePath: string,
  options?: ExtractShardPortalOptions
): Promise<ShardPortalSummary> {
  const t0 = performance.now();
  const verifyExactSingleCuts = options?.verifyExactSingleCuts ?? true;
  const includeInternalEntries = options?.includeInternalEntries ?? true;

  const { nodes, edges } = options?.preloadedGraph
    ? { nodes: options.preloadedGraph.nodes, edges: options.preloadedGraph.edges }
    : await loadShardNodesAndEdges(driver);

  const nodeMap = new Map<string, GraphNode>();
  for (const n of nodes) nodeMap.set(n.id, n);

  const edgeMap = new Map<string, GraphEdge>();
  const adj = new Map<string, GraphEdge[]>();
  const cutCosts = new Map<string, number>();
  const cutFromMap = new Map<string, Set<string>>();

  for (const e of edges) {
    edgeMap.set(e.id, e);
    let list = adj.get(e.from);
    if (!list) {
      list = [];
      adj.set(e.from, list);
    }
    list.push(e);

    const c = edgeUnitCost(e);
    const prev = cutCosts.get(e.cutId);
    if (prev === undefined || c < prev) {
      cutCosts.set(e.cutId, c);
    }
    let froms = cutFromMap.get(e.cutId);
    if (!froms) {
      froms = new Set();
      cutFromMap.set(e.cutId, froms);
    }
    froms.add(e.from);
  }

  // Detect canonical portals + any explicit overrides
  const detectedPortals = detectShardPortals(nodes, edges);
  const portalMap = new Map<string, PortalNodeRef>(detectedPortals.map((p) => [p.id, p]));
  for (const extraId of options?.extraPortalIds ?? []) {
    if (portalMap.has(extraId)) continue;
    const node = nodeMap.get(extraId);
    if (node && !node.tierZero && node.id !== 'entry:internet') {
      portalMap.set(extraId, {
        id: node.id,
        label: node.label,
        kind: node.kind,
        name: node.name,
        portalKind: 'cluster-portal',
      });
    }
  }

  const portals = [...portalMap.values()].sort((a, b) => a.id.localeCompare(b.id));
  const portalIds = portals.map((p) => p.id);

  if (portalIds.length === 0) {
    return {
      shardId,
      storePath,
      effectiveNodes: nodes.length,
      effectiveEdges: edges.length,
      entries: [],
      portals: [],
      tierZeros: [],
      summaryEdges: [],
      extractedMs: Number((performance.now() - t0).toFixed(3)),
    };
  }

  // Tag :Portal nodes in Relate (falls back cleanly to read-only parameterized queries if store is readOnly)
  let usePortalLabelQueries = false;
  try {
    await driver.query(CYPHER_QUERIES.tagPortalNodes, { portalIds });
    usePortalLabelQueries = true;
  } catch {
    usePortalLabelQueries = false;
  }

  const [outRes, inRes, bridgeRes] = await Promise.all([
    usePortalLabelQueries
      ? driver.query(WRITABLE_PORTAL_OUT_QUERY)
      : driver.query(READONLY_PORTAL_OUT_QUERY, { portalIds }),
    usePortalLabelQueries
      ? driver.query(WRITABLE_PORTAL_IN_QUERY)
      : driver.query(READONLY_PORTAL_IN_QUERY, { portalIds }),
    usePortalLabelQueries
      ? driver.query(WRITABLE_PORTAL_BRIDGE_QUERY)
      : driver.query(READONLY_PORTAL_BRIDGE_QUERY, { portalIds }),
  ]);

  const summaryEdges: PortalSummaryEdge[] = [];
  const activeEntries = new Map<string, { id: string; internetExposed: boolean; namespace: string }>();
  const activeTierZeros = new Map<string, { id: string; name: string }>();
  let seq = 0;

  const verifySingleCutsForPair = async (
    fromId: string,
    toId: string,
    pathCutIds: string[]
  ): Promise<string[]> => {
    if (!verifyExactSingleCuts || pathCutIds.length === 0) return [];
    const exact: string[] = [];
    for (const cid of pathCutIds) {
      if (adj.size > 0) {
        if (!isReachableWithoutCut(adj, fromId, toId, cid)) {
          exact.push(cid);
        }
      } else {
        const froms = cutFromMap.get(cid);
        const checkRes = await driver.withSimulatedCuts(
          [cid],
          (q) => q(CHECK_SINGLE_PAIR_QUERY, { fromId, toId }),
          froms ? { fromIds: [...froms] } : undefined
        );
        if (checkRes.rows.length === 0) {
          exact.push(cid);
        }
      }
    }
    return exact;
  };

  // Deduplicate by (kind, fromId, toId) keeping strictly minimum hopWeight
  const dedupRawRows = (
    rows: Record<string, unknown>[],
    kind: 'PORTAL_OUT' | 'PORTAL_IN' | 'PORTAL_BRIDGE'
  ): Record<string, unknown>[] => {
    const best = new Map<string, Record<string, unknown>>();
    for (const r of rows) {
      const fromId = String(r.fromId ?? '');
      const toId = String(r.toId ?? '');
      if (!fromId || !toId || fromId === toId) continue;
      const hops = Math.max(1, Number(r.hopWeight ?? 1));
      const key = `${kind}|${fromId}|${toId}`;
      const prev = best.get(key);
      if (!prev || hops < Math.max(1, Number(prev.hopWeight ?? 1))) {
        best.set(key, r);
      }
    }
    return [...best.values()];
  };

  // 1. PORTAL_OUT: Entry -> OutboundPortal
  for (const row of dedupRawRows(outRes.rows, 'PORTAL_OUT')) {
    const fromId = String(row.fromId);
    const toId = String(row.toId);
    const entryNode = nodeMap.get(fromId);
    const internetExposed =
      fromId === 'entry:internet' ||
      Boolean(row.internetExposed) ||
      Boolean(entryNode?.internetExposed);
    if (!includeInternalEntries && !internetExposed) continue;

    const namespace = String(row.namespace ?? entryNode?.namespace ?? 'default');
    const rawEdges = Array.isArray(row.witnessEdgeIds) ? row.witnessEdgeIds.map(String) : [];
    const rawCuts = Array.isArray(row.pathCutIds) ? row.pathCutIds.map(String) : [];
    const { witnessEdgeIds, pathCutIds } = normalizeForwardEdges(rawEdges, rawCuts, fromId, edgeMap);
    const hopWeight = Math.max(1, Number(row.hopWeight ?? (witnessEdgeIds.length || 1)));
    const exactSingleCutIds = await verifySingleCutsForPair(fromId, toId, pathCutIds);
    const minCutRes: { cost: number; bound: MinCutBoundKind } =
      adj.size > 0
        ? computeShardPairLabelMinCut(adj, cutCosts, fromId, toId, exactSingleCutIds)
        : exactSingleCutIds.length > 0
          ? {
              cost: Math.min(...exactSingleCutIds.map((c) => cutCosts.get(c) ?? 4.0)),
              bound: 'upper-bound',
            }
          : { cost: Number.POSITIVE_INFINITY, bound: 'incomplete' };

    activeEntries.set(fromId, { id: fromId, internetExposed, namespace });
    summaryEdges.push({
      id: `out-${++seq}`,
      shardId,
      kind: 'PORTAL_OUT',
      fromId,
      toId,
      hopWeight,
      witnessEdgeIds,
      pathCutIds,
      exactSingleCutIds,
      minCutCost: minCutRes.cost,
      minCutBound: minCutRes.bound,
    });
  }

  // 2. PORTAL_IN: InboundPortal -> TierZero
  for (const row of dedupRawRows(inRes.rows, 'PORTAL_IN')) {
    const fromId = String(row.fromId);
    const toId = String(row.toId);
    const tzNode = nodeMap.get(toId);
    const targetName = String(row.targetName ?? tzNode?.name ?? toId.replace(/^tz:/, ''));

    const rawEdges = Array.isArray(row.witnessEdgeIds) ? row.witnessEdgeIds.map(String) : [];
    const rawCuts = Array.isArray(row.pathCutIds) ? row.pathCutIds.map(String) : [];
    const { witnessEdgeIds, pathCutIds } = normalizeForwardEdges(rawEdges, rawCuts, fromId, edgeMap);
    const hopWeight = Math.max(1, Number(row.hopWeight ?? (witnessEdgeIds.length || 1)));
    const exactSingleCutIds = await verifySingleCutsForPair(fromId, toId, pathCutIds);
    const minCutRes: { cost: number; bound: MinCutBoundKind } =
      adj.size > 0
        ? computeShardPairLabelMinCut(adj, cutCosts, fromId, toId, exactSingleCutIds)
        : exactSingleCutIds.length > 0
          ? {
              cost: Math.min(...exactSingleCutIds.map((c) => cutCosts.get(c) ?? 4.0)),
              bound: 'upper-bound',
            }
          : { cost: Number.POSITIVE_INFINITY, bound: 'incomplete' };

    activeTierZeros.set(toId, { id: toId, name: targetName });
    summaryEdges.push({
      id: `in-${++seq}`,
      shardId,
      kind: 'PORTAL_IN',
      fromId,
      toId,
      hopWeight,
      witnessEdgeIds,
      pathCutIds,
      exactSingleCutIds,
      minCutCost: minCutRes.cost,
      minCutBound: minCutRes.bound,
    });
  }

  // 3. PORTAL_BRIDGE: InboundPortal -> OutboundPortal (stepping-stone cluster transit)
  for (const row of dedupRawRows(bridgeRes.rows, 'PORTAL_BRIDGE')) {
    const fromId = String(row.fromId);
    const toId = String(row.toId);

    const rawEdges = Array.isArray(row.witnessEdgeIds) ? row.witnessEdgeIds.map(String) : [];
    const rawCuts = Array.isArray(row.pathCutIds) ? row.pathCutIds.map(String) : [];
    const { witnessEdgeIds, pathCutIds } = normalizeForwardEdges(rawEdges, rawCuts, fromId, edgeMap);
    const hopWeight = Math.max(1, Number(row.hopWeight ?? (witnessEdgeIds.length || 1)));
    const exactSingleCutIds = await verifySingleCutsForPair(fromId, toId, pathCutIds);
    const minCutRes: { cost: number; bound: MinCutBoundKind } =
      adj.size > 0
        ? computeShardPairLabelMinCut(adj, cutCosts, fromId, toId, exactSingleCutIds)
        : exactSingleCutIds.length > 0
          ? {
              cost: Math.min(...exactSingleCutIds.map((c) => cutCosts.get(c) ?? 4.0)),
              bound: 'upper-bound',
            }
          : { cost: Number.POSITIVE_INFINITY, bound: 'incomplete' };

    summaryEdges.push({
      id: `bridge-${++seq}`,
      shardId,
      kind: 'PORTAL_BRIDGE',
      fromId,
      toId,
      hopWeight,
      witnessEdgeIds,
      pathCutIds,
      exactSingleCutIds,
      minCutCost: minCutRes.cost,
      minCutBound: minCutRes.bound,
    });
  }

  // Keep only portals that actually participate in at least one summary edge OR are explicit boundary refs
  const participatingPortalIds = new Set<string>();
  for (const se of summaryEdges) {
    if (portalMap.has(se.fromId)) participatingPortalIds.add(se.fromId);
    if (portalMap.has(se.toId)) participatingPortalIds.add(se.toId);
  }
  // Retain all detected portals if shard has any portals so isolated outbound/inbound targets still merge with globalEdges
  const finalPortals = portals.filter(
    (p) => participatingPortalIds.has(p.id) || p.portalKind === 'cloud-iam' || p.portalKind === 'registry' || p.portalKind === 'gitops-repo' || p.portalKind === 'data-asset' || p.portalKind === 'cluster-portal'
  );

  return {
    shardId,
    storePath,
    effectiveNodes: nodes.length,
    effectiveEdges: edges.length,
    entries: [...activeEntries.values()].sort((a, b) => a.id.localeCompare(b.id)),
    portals: finalPortals,
    tierZeros: [...activeTierZeros.values()].sort((a, b) => a.id.localeCompare(b.id)),
    summaryEdges,
    extractedMs: Number((performance.now() - t0).toFixed(3)),
  };
}
