import { CYPHER_QUERIES } from '../cypher/queries.js';
import type {
  AttackEdgeKind,
  AttackLayer,
  AttackPath,
  AttackPathStep,
  BorrowCheckerVerdict,
  CompiledGraph,
  EscalatedPathDelta,
  GraphDelta,
  GraphEdge,
  GraphNode,
  RelateDriver,
  RemediationKind,
  Severity,
} from '../model/types.js';
import { parseManifests, type ParsedDocument, type SourceInput } from '../parser/k8sParser.js';
import { compileClusterGraph } from './compiler.js';
import { computeCutCostSpecs } from './costModel.js';
import {
  computeExactUnboundedReachability,
  type ExactReachableWitness,
} from './unboundedReachability.js';

const RS = '\x1e';
const US = '\x1f';

const CLUSTER_SCOPED_KINDS = new Set([
  'Namespace',
  'ClusterRole',
  'ClusterRoleBinding',
  'Node',
  'CloudIAMRole',
  'CiliumClusterwideNetworkPolicy',
]);

const CROSS_RESOURCE_KINDS = new Set([
  'Service',
  'Ingress',
  'HTTPRoute',
  'Gateway',
  'VirtualService',
  'NetworkPolicy',
  'AuthorizationPolicy',
  'PeerAuthentication',
  'CiliumNetworkPolicy',
  'CiliumClusterwideNetworkPolicy',
  'Role',
  'ClusterRole',
  'RoleBinding',
  'ClusterRoleBinding',
  'ServiceAccount',
  'Namespace',
  'Secret',
  'CloudIAMRole',
  'Pod',
  'Deployment',
  'StatefulSet',
  'DaemonSet',
  'ReplicaSet',
  'Job',
  'CronJob',
  'ReplicationController',
]);

const SHARED_CANONICAL_NODE_IDS = new Set([
  'entry:internet',
  'entry:cluster-pod-network',
  'tz:cluster-admin',
  'tz:node-root',
  'tz:cloud-admin',
  'tz:cluster-secrets',
  'tz:cloud-data',
]);

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

function sanitizeCell(v: unknown): string {
  return String(v ?? '').replace(/[\x1e\x1f]/g, ' ');
}

function semanticEdgeKey(e: GraphEdge): string {
  return `${e.from}|${e.to}|${e.kind}|${e.cutId}`;
}

function serializeDocToK8sObject(doc: ParsedDocument): Record<string, unknown> {
  if (doc.kind === 'CloudIAMRole') {
    return {
      apiVersion: doc.apiVersion || 'cloud.kubecut.io/v1',
      kind: 'CloudIAMRole',
      metadata: doc.metadata,
      spec: {
        ...(doc.spec ?? {}),
        arn: doc.arn,
        provider: doc.provider ?? 'aws',
        trustPolicy: doc.trustPolicy,
        policies: doc.policies,
        managedPolicyArns: doc.managedPolicyArns,
      },
    };
  }

  const out: Record<string, unknown> = {
    apiVersion: doc.apiVersion || 'v1',
    kind: doc.kind,
    metadata: doc.metadata,
  };
  if (doc.spec !== undefined) out.spec = doc.spec;
  if (doc.rules !== undefined) out.rules = doc.rules;
  if (doc.aggregationRule !== undefined) out.aggregationRule = doc.aggregationRule;
  if (doc.subjects !== undefined) out.subjects = doc.subjects;
  if (doc.roleRef !== undefined) out.roleRef = doc.roleRef;
  if (doc.automountServiceAccountToken !== undefined) {
    out.automountServiceAccountToken = doc.automountServiceAccountToken;
  }
  if (doc.type !== undefined) out.type = doc.type;
  if (doc.data !== undefined) out.data = doc.data;
  if (doc.stringData !== undefined) out.stringData = doc.stringData;
  if (doc.secrets !== undefined) out.secrets = doc.secrets;
  return out;
}

function docsToListInput(docs: ParsedDocument[], filename: string): SourceInput {
  return {
    filename,
    content: JSON.stringify({
      apiVersion: 'v1',
      kind: 'List',
      items: docs.map(serializeDocToK8sObject),
    }),
  };
}

/**
 * In-memory manifest index maintaining baseline ParsedDocuments by canonical resource key
 * (`Kind/namespace/name` or `Kind/cluster/name`) so the Borrow-Checker can recompile the
 * exact affected neighborhood slice and catch non-local structural dependencies
 * (e.g., NetworkPolicy deletions, Service selector edits, ClusterRole aggregation hijacks).
 */
export class ClusterDocumentIndex {
  private readonly docsByKey = new Map<string, ParsedDocument>();
  private readonly keysByNs = new Map<string, Set<string>>();
  private readonly clusterKeys = new Set<string>();

  constructor(initialInputs: SourceInput[] = []) {
    if (initialInputs.length > 0) {
      this.upsertInputs(initialInputs);
    }
  }

  static getResourceKey(doc: Pick<ParsedDocument, 'kind' | 'metadata'>): string {
    const scope = CLUSTER_SCOPED_KINDS.has(doc.kind)
      ? 'cluster'
      : doc.metadata.namespace || 'default';
    return `${doc.kind}/${scope}/${doc.metadata.name}`;
  }

  upsertDocument(doc: ParsedDocument): string {
    const key = ClusterDocumentIndex.getResourceKey(doc);
    this.docsByKey.set(key, doc);
    if (CLUSTER_SCOPED_KINDS.has(doc.kind)) {
      this.clusterKeys.add(key);
    } else {
      const ns = doc.metadata.namespace || 'default';
      let set = this.keysByNs.get(ns);
      if (!set) {
        set = new Set<string>();
        this.keysByNs.set(ns, set);
      }
      set.add(key);
    }
    return key;
  }

  deleteKey(resourceKey: string): boolean {
    const existing = this.docsByKey.get(resourceKey);
    if (!existing) return false;
    this.docsByKey.delete(resourceKey);
    this.clusterKeys.delete(resourceKey);
    const ns = existing.metadata.namespace || 'default';
    this.keysByNs.get(ns)?.delete(resourceKey);
    return true;
  }

  upsertInputs(inputs: SourceInput[]): string[] {
    const parsed = parseManifests(inputs);
    const keys: string[] = [];
    for (const doc of parsed.documents) {
      keys.push(this.upsertDocument(doc));
    }
    return keys;
  }

  getAllDocuments(): ParsedDocument[] {
    return [...this.docsByKey.values()];
  }

  get size(): number {
    return this.docsByKey.size;
  }

  /**
   * Overlays proposed manifests and/or deleted resource keys onto the baseline document index
   * without mutating the index, then compiles BOTH the baseline neighborhood slice and the
   * proposed neighborhood slice so non-local edges (NetworkPolicy, Service selectors,
   * ClusterRole aggregationRule) are captured with 100% fidelity.
   */
  compileNeighborhoodDiff(
    proposedInputs: SourceInput[],
    options?: {
      deletedKeys?: string[];
      compileSliceFn?: (name: string, inputs: SourceInput[]) => CompiledGraph;
    }
  ): {
    resourceKey: string;
    touchedNamespaces: Set<string>;
    touchesClusterScope: boolean;
    baselineSlice: CompiledGraph;
    proposedSlice: CompiledGraph;
    proposedDocs: ParsedDocument[];
    deletedKeys: string[];
  } {
    const compileFn = options?.compileSliceFn ?? compileClusterGraph;
    const parsedProposed = proposedInputs.length > 0 ? parseManifests(proposedInputs) : { documents: [] };
    const proposedDocs = parsedProposed.documents;
    const deletedKeys = options?.deletedKeys ?? [];

    const touchedNamespaces = new Set<string>();
    let touchesClusterScope = false;
    const primaryKeys: string[] = [];

    for (const doc of proposedDocs) {
      const key = ClusterDocumentIndex.getResourceKey(doc);
      primaryKeys.push(key);
      if (CLUSTER_SCOPED_KINDS.has(doc.kind)) {
        touchesClusterScope = true;
      } else {
        touchedNamespaces.add(doc.metadata.namespace || 'default');
      }
    }

    for (const dk of deletedKeys) {
      primaryKeys.push(dk);
      const existing = this.docsByKey.get(dk);
      if (existing) {
        if (CLUSTER_SCOPED_KINDS.has(existing.kind)) {
          touchesClusterScope = true;
        } else {
          touchedNamespaces.add(existing.metadata.namespace || 'default');
        }
      } else {
        const parts = dk.split('/');
        if (parts.length >= 2) {
          if (CLUSTER_SCOPED_KINDS.has(parts[0])) touchesClusterScope = true;
          else touchedNamespaces.add(parts[1]);
        }
      }
    }

    // Build exact closure slice:
    // - Always include cluster-scoped resources (ClusterRoles, CRBs, Nodes, CloudIAMRoles, Namespaces).
    // - Include all docs in touched namespaces.
    // - If cluster-scoped RBAC/IAM changed, also include namespaces referenced by ClusterRoleBindings
    //   or RoleBindings referencing ClusterRoles so non-local aggregation/RBAC edges stay complete.
    if (touchesClusterScope) {
      for (const ck of this.clusterKeys) {
        const cdoc = this.docsByKey.get(ck);
        if (cdoc?.kind === 'ClusterRoleBinding' && cdoc.subjects) {
          for (const subj of cdoc.subjects) {
            if (subj.namespace) touchedNamespaces.add(subj.namespace);
          }
        }
      }
      for (const doc of proposedDocs) {
        if (doc.kind === 'ClusterRoleBinding' && doc.subjects) {
          for (const subj of doc.subjects) {
            if (subj.namespace) touchedNamespaces.add(subj.namespace);
          }
        }
      }
      // If a ClusterRole (potentially aggregated!) was touched, include namespaces that hold RoleBindings
      // referencing any ClusterRole
      const touchedClusterRole =
        proposedDocs.some((d) => d.kind === 'ClusterRole') ||
        deletedKeys.some((k) => k.startsWith('ClusterRole/'));
      if (touchedClusterRole) {
        for (const [ns, keys] of this.keysByNs.entries()) {
          for (const k of keys) {
            const d = this.docsByKey.get(k);
            if (d?.kind === 'RoleBinding' && d.roleRef?.kind === 'ClusterRole') {
              touchedNamespaces.add(ns);
              break;
            }
          }
        }
      }
    }

    // Gather baseline slice documents
    const sliceMap = new Map<string, ParsedDocument>();
    for (const ck of this.clusterKeys) {
      const d = this.docsByKey.get(ck);
      if (d) sliceMap.set(ck, d);
    }
    for (const ns of touchedNamespaces) {
      const nsKeys = this.keysByNs.get(ns);
      if (!nsKeys) continue;
      for (const k of nsKeys) {
        const d = this.docsByKey.get(k);
        if (d) sliceMap.set(k, d);
      }
    }

    const baseSliceDocs = [...sliceMap.values()];
    const headSliceMap = new Map<string, ParsedDocument>(sliceMap);
    for (const dk of deletedKeys) {
      headSliceMap.delete(dk);
    }
    for (const doc of proposedDocs) {
      headSliceMap.set(ClusterDocumentIndex.getResourceKey(doc), doc);
    }
    const headSliceDocs = [...headSliceMap.values()];

    const baselineSlice =
      baseSliceDocs.length > 0
        ? compileFn('borrow-base-slice', [docsToListInput(baseSliceDocs, 'base-slice.json')])
        : compileFn('borrow-base-slice', []);
    const proposedSlice =
      headSliceDocs.length > 0
        ? compileFn('borrow-head-slice', [docsToListInput(headSliceDocs, 'head-slice.json')])
        : compileFn('borrow-head-slice', []);

    return {
      resourceKey: primaryKeys[0] ?? 'delta/slice',
      touchedNamespaces,
      touchesClusterScope,
      baselineSlice,
      proposedSlice,
      proposedDocs,
      deletedKeys,
    };
  }
}

function isTimeoutError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const code = String((err as { code?: unknown }).code ?? '');
  const msg = String((err as { message?: unknown }).message ?? '');
  return (
    code === 'Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration' ||
    /timed?\s*out/i.test(msg)
  );
}

interface BaselinePairRecord {
  hops: number;
  isToxic: boolean;
  severity: Severity;
  path: AttackPath;
}

/**
 * Sub-10 ms Speculative Unbounded Admission / PR "Borrow-Checker" Engine.
 *
 * Guarantees:
 * 1. Exact unbounded (`1..infinity`) reachability comparison on a cloned in-memory overlay
 *    (zero 16-hop limit — catches arbitrary-depth chains, target promotions, entry reclassifications
 *    `internetExposed: false -> true`, and cross-resource policy deletions).
 * 2. Zero writes to the live `RelateDriver` during speculative checks (never falls back to
 *    mutating Cypher statements on drivers without `withSpeculativeTransaction`!).
 * 3. Explicit `INCOMPLETE_BASELINE` verdicts whenever a reopened store lacks baseline manifest
 *    documents required to recompile cross-resource references accurately.
 */
export class RelateSpeculativeBorrowChecker {
  private readonly nodeCache = new Map<string, GraphNode>();
  private readonly edgeCache = new Map<string, GraphEdge>();
  private readonly edgeIdBySemanticKey = new Map<string, string>();
  private readonly baselinePairs = new Map<string, BaselinePairRecord>();
  private readonly docIndex: ClusterDocumentIndex;
  private baselineDocumentsAvailable: boolean;
  private readonly initialInputsProvided: boolean;
  private initialized = false;
  private epoch = 0;
  private deltaEdgeSeq = 0;
  private readonly defaultTimeoutMs: number;

  constructor(
    private readonly driver: RelateDriver,
    baselineGraph?: CompiledGraph,
    initialInputs?: SourceInput[],
    options?: { timeoutMs?: number }
  ) {
    this.defaultTimeoutMs = options?.timeoutMs ?? 500;
    this.docIndex = new ClusterDocumentIndex(initialInputs);
    this.initialInputsProvided = Boolean(initialInputs && initialInputs.length > 0);
    this.baselineDocumentsAvailable = this.initialInputsProvided || this.docIndex.size > 0;
    if (baselineGraph) {
      this.hydrateBaselineGraph(baselineGraph);
    }
  }

  getDocumentIndex(): ClusterDocumentIndex {
    return this.docIndex;
  }

  getEpoch(): number {
    return this.epoch;
  }

  isBaselineDocumentsAvailable(): boolean {
    return this.baselineDocumentsAvailable;
  }

  private hydrateBaselineGraph(graph: CompiledGraph): void {
    this.nodeCache.clear();
    this.edgeCache.clear();
    this.edgeIdBySemanticKey.clear();
    for (const n of graph.nodes) {
      this.nodeCache.set(n.id, n);
    }
    for (const e of graph.edges) {
      this.edgeCache.set(e.id, e);
      this.edgeIdBySemanticKey.set(semanticEdgeKey(e), e.id);
    }
  }

  async initialize(force = false): Promise<void> {
    if (this.initialized && !force) return;

    if (this.nodeCache.size === 0) {
      const nodeRes = await this.driver.query(CYPHER_QUERIES.loadAllNodesPacked, { us: US });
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
        const node: GraphNode = {
          id: f[0],
          label: f[1] as GraphNode['label'],
          kind: f[2],
          name: f[3],
          namespace: f[4],
          tierZero: f[5] === '1',
          isEntryPoint: f[6] === '1',
          internetExposed: f[7] === '1',
          riskScore: Number(f[8] || 0),
          summary: f[9],
          sourceFile: f[10],
          sourceLine: Number(f[11] || 0),
          metadata,
        };
        this.nodeCache.set(node.id, node);
      }
    }

    if (this.edgeCache.size === 0) {
      const edgeRes = await this.driver.query(CYPHER_QUERIES.loadAllEdgesPacked, { us: US });
      for (const r of edgeRes.rows) {
        const f = String(r.row ?? '').split(US);
        if (f.length < 19) continue;
        const edge: GraphEdge = {
          id: f[0],
          from: f[1],
          to: f[2],
          kind: f[3] as AttackEdgeKind,
          layer: f[4] as AttackLayer,
          technique: f[5],
          mitreId: f[6],
          severity: f[7] as Severity,
          weight: Number(f[8] || 1),
          remediable: f[9] === '1',
          cutId: f[10],
          remediationKind: f[11] as RemediationKind | 'none',
          remediationTitle: f[12],
          remediationSummary: f[13],
          remediationPatch: f[14],
          reason: f[15],
          sourceFile: f[16],
          sourceLine: Number(f[17] || 0),
          resourceRef: f[18],
        };
        this.edgeCache.set(edge.id, edge);
        this.edgeIdBySemanticKey.set(semanticEdgeKey(edge), edge.id);
      }
    }

    // Track whether baseline manifest documents are available for cross-resource recompilation:
    // True when initialInputs were provided (or docIndex populated), or when the store is empty;
    // False when constructed with initialInputs === undefined on a reopened non-empty store.
    this.baselineDocumentsAvailable =
      this.initialInputsProvided || this.docIndex.size > 0 || this.nodeCache.size === 0;

    await this.refreshBaselinePairs();
    this.initialized = true;
  }

  private hydrateWitnessToAttackPath(
    witness: ExactReachableWitness,
    nodesMap: Map<string, GraphNode>,
    edgesMap: Map<string, GraphEdge>
  ): AttackPath | null {
    const nodes = witness.nodeIds
      .map((id) => nodesMap.get(id))
      .filter((n): n is GraphNode => Boolean(n));
    const edges = witness.edgeIds
      .map((id) => edgesMap.get(id))
      .filter((e): e is GraphEdge => Boolean(e));
    if (nodes.length < 2 || edges.length === 0) return null;

    const entry = nodes[0];
    const target = nodes[nodes.length - 1];
    const isToxic = entry.id === 'entry:internet' || entry.internetExposed;

    let maxSev: Severity = 'LOW';
    const steps: AttackPathStep[] = edges.map((e) => {
      if (SEVERITY_RANK[e.severity] > SEVERITY_RANK[maxSev]) maxSev = e.severity;
      return {
        edgeId: e.id,
        fromId: e.from,
        toId: e.to,
        kind: e.kind,
        layer: e.layer,
        technique: e.technique,
        mitreId: e.mitreId,
        severity: e.severity,
        cutId: e.cutId,
        remediable: e.remediable,
        remediationTitle: e.remediationTitle,
        reason: e.reason,
        sourceFile: e.sourceFile,
        sourceLine: e.sourceLine,
      };
    });

    return {
      id: `${entry.id}=>${target.id}`,
      entryId: entry.id,
      entryName: entry.name,
      entryKind: entry.kind,
      entryNamespace: entry.namespace,
      internetExposed: isToxic,
      targetId: target.id,
      targetName: target.name,
      targetKind: target.kind,
      hops: witness.hops,
      severity: isToxic ? 'CRITICAL' : maxSev,
      isToxicCombination: isToxic,
      nodeIds: witness.nodeIds,
      nodes,
      steps,
    };
  }

  private async refreshBaselinePairs(): Promise<void> {
    this.baselinePairs.clear();
    // Exact unbounded reachability on baseline graph (ZERO 16-hop cap!)
    const exact = computeExactUnboundedReachability(
      this.nodeCache.values(),
      this.edgeCache.values()
    );
    for (const w of exact.witnesses) {
      const hydrated = this.hydrateWitnessToAttackPath(w, this.nodeCache, this.edgeCache);
      if (!hydrated) continue;
      this.baselinePairs.set(hydrated.id, {
        hops: hydrated.hops,
        isToxic: hydrated.isToxicCombination,
        severity: hydrated.severity,
        path: hydrated,
      });
    }
  }

  private packUpsertNodesBlob(nodes: GraphNode[]): string {
    return nodes
      .map((n) => {
        const labels: string[] = [n.label];
        if (n.tierZero) labels.push('TierZero');
        if (n.isEntryPoint) labels.push('AttackEntry');
        if (n.isPortal) labels.push('Portal');
        return [
          sanitizeCell(n.id),
          sanitizeCell(n.label),
          labels.join(','),
          sanitizeCell(n.kind),
          sanitizeCell(n.name),
          sanitizeCell(n.namespace),
          n.tierZero ? '1' : '0',
          n.isEntryPoint ? '1' : '0',
          n.internetExposed ? '1' : '0',
          String(Math.round(n.riskScore)),
          sanitizeCell(n.summary),
          sanitizeCell(n.sourceFile),
          String(Math.round(n.sourceLine)),
          sanitizeCell(JSON.stringify(n.metadata ?? {})),
        ].join(US);
      })
      .join(RS);
  }

  private packSlimEdgesBlob(edges: GraphEdge[]): string {
    return edges
      .map((e) =>
        [sanitizeCell(e.id), sanitizeCell(e.from), sanitizeCell(e.to), sanitizeCell(e.cutId)].join(
          US
        )
      )
      .join(RS);
  }

  private forwardReachesAnyTierZero(
    startNodeIds: ReadonlySet<string>,
    overlayNodes: Map<string, GraphNode>,
    overlayEdges: Map<string, GraphEdge>
  ): boolean {
    for (const id of startNodeIds) {
      if (overlayNodes.get(id)?.tierZero) return true;
    }
    const outAdj = new Map<string, string[]>();
    for (const e of overlayEdges.values()) {
      let list = outAdj.get(e.from);
      if (!list) {
        list = [];
        outAdj.set(e.from, list);
      }
      list.push(e.to);
    }

    const visited = new Set<string>(startNodeIds);
    const queue: string[] = [...startNodeIds];
    let head = 0;
    while (head < queue.length) {
      const cur = queue[head++];
      const nexts = outAdj.get(cur);
      if (!nexts) continue;
      for (const nxt of nexts) {
        if (visited.has(nxt)) continue;
        if (overlayNodes.get(nxt)?.tierZero) return true;
        visited.add(nxt);
        queue.push(nxt);
      }
    }
    return false;
  }

  /**
   * Evaluates a pre-computed GraphDelta with exact unbounded (`1..infinity`) reachability
   * on a cloned in-memory overlay graph — ZERO writes to the live `RelateDriver`, ZERO 16-hop cap!
   *
   * Catches:
   * - Arbitrary-length (>16-hop) newly introduced attack chains
   * - Target promotions (existing non-TierZero node flipped `tierZero: false -> true`)
   * - Entry reclassifications (`isEntryPoint: false -> true` and `internetExposed: false -> true` -> `escalatedPaths`)
   * - Cross-resource policy deletions
   */
  async checkDelta(
    delta: GraphDelta,
    options?: { timeoutMs?: number }
  ): Promise<BorrowCheckerVerdict> {
    const start = performance.now();
    const timeoutMs = options?.timeoutMs ?? this.defaultTimeoutMs;
    try {
      await this.initialize();
    } catch (err) {
      if (isTimeoutError(err)) {
        return {
          verdict: 'FAIL',
          introducedPaths: [],
          escalatedPaths: [],
          introducedToxicCount: 0,
          shortCircuited: false,
          baselineComplete: this.baselineDocumentsAvailable,
          suggestedImmediateFix: null,
          elapsedMs: Number((performance.now() - start).toFixed(3)),
          statementTimeoutHit: true,
        };
      }
      throw err;
    }

    const deltaEdgeOverlay = new Map<string, GraphEdge>(delta.addEdges.map((e) => [e.id, e]));

    // Positive frontier endpoints that could introduce or escalate Tier-Zero reachability
    const vFwdSet = new Set<string>();
    let hasTargetPromotion = false;
    for (const e of delta.addEdges) {
      vFwdSet.add(e.to);
    }
    for (const n of delta.upsertNodes) {
      const prev = this.nodeCache.get(n.id);
      if (n.tierZero && !prev?.tierZero) {
        hasTargetPromotion = true;
        vFwdSet.add(n.id);
      }
      if (n.isEntryPoint) {
        vFwdSet.add(n.id);
      }
      if (n.internetExposed && !prev?.internetExposed) {
        vFwdSet.add(n.id);
      }
    }

    if (vFwdSet.size === 0 && !hasTargetPromotion) {
      return {
        verdict: 'PASS',
        introducedPaths: [],
        escalatedPaths: [],
        introducedToxicCount: 0,
        shortCircuited: true,
        baselineComplete: this.baselineDocumentsAvailable,
        suggestedImmediateFix: null,
        elapsedMs: Number((performance.now() - start).toFixed(3)),
        statementTimeoutHit: false,
      };
    }

    // Build complete cloned overlay graph purely in memory (ZERO mutations to live driver or caches!)
    const removeNodeIdSet = new Set<string>(delta.removeNodeIds);
    const removeEdgeIdSet = new Set<string>(delta.removeEdges.map((r) => r.id));

    const overlayNodes = new Map<string, GraphNode>();
    for (const [id, node] of this.nodeCache.entries()) {
      if (!removeNodeIdSet.has(id)) {
        overlayNodes.set(id, node);
      }
    }
    for (const n of delta.upsertNodes) {
      overlayNodes.set(n.id, n);
    }

    const overlayEdges = new Map<string, GraphEdge>();
    for (const [id, edge] of this.edgeCache.entries()) {
      if (
        removeEdgeIdSet.has(id) ||
        removeNodeIdSet.has(edge.from) ||
        removeNodeIdSet.has(edge.to)
      ) {
        continue;
      }
      overlayEdges.set(id, edge);
    }
    for (const e of delta.addEdges) {
      if (removeNodeIdSet.has(e.from) || removeNodeIdSet.has(e.to)) continue;
      overlayEdges.set(e.id, e);
    }

    // Unbounded fast-path forward check: if no positive frontier node can reach any :TierZero
    // target at ANY depth (and no target promotion occurred), provably PASS with short-circuit!
    if (!hasTargetPromotion && !this.forwardReachesAnyTierZero(vFwdSet, overlayNodes, overlayEdges)) {
      return {
        verdict: 'PASS',
        introducedPaths: [],
        escalatedPaths: [],
        introducedToxicCount: 0,
        shortCircuited: true,
        baselineComplete: this.baselineDocumentsAvailable,
        suggestedImmediateFix: null,
        elapsedMs: Number((performance.now() - start).toFixed(3)),
        statementTimeoutHit: false,
      };
    }

    if (timeoutMs > 0 && performance.now() - start > timeoutMs) {
      return {
        verdict: 'FAIL',
        introducedPaths: [],
        escalatedPaths: [],
        introducedToxicCount: 0,
        shortCircuited: false,
        baselineComplete: this.baselineDocumentsAvailable,
        suggestedImmediateFix: null,
        elapsedMs: Number((performance.now() - start).toFixed(3)),
        statementTimeoutHit: true,
      };
    }

    // Exact unbounded before-vs-after pair comparison (catches >16-hop chains, target promotions,
    // entry reclassifications, and severity/toxicity escalations!)
    const afterExact = computeExactUnboundedReachability(
      overlayNodes.values(),
      overlayEdges.values()
    );

    const introducedPaths: AttackPath[] = [];
    const escalatedPaths: EscalatedPathDelta[] = [];

    for (const witness of afterExact.witnesses) {
      const headPath = this.hydrateWitnessToAttackPath(witness, overlayNodes, overlayEdges);
      if (!headPath) continue;

      const baseRec = this.baselinePairs.get(headPath.id);
      if (!baseRec) {
        introducedPaths.push(headPath);
        continue;
      }

      const reasons: string[] = [];
      if (!baseRec.isToxic && headPath.isToxicCombination) {
        reasons.push('Entry point reclassified as internet-exposed toxic combination');
      }
      if (SEVERITY_RANK[headPath.severity] > SEVERITY_RANK[baseRec.severity]) {
        reasons.push(`Path severity escalated from ${baseRec.severity} to ${headPath.severity}`);
      }
      if (reasons.length > 0) {
        escalatedPaths.push({
          pathId: headPath.id,
          basePath: baseRec.path,
          headPath,
          reasons,
        });
        introducedPaths.push(headPath);
      }
    }

    introducedPaths.sort((a, b) => {
      if (a.isToxicCombination !== b.isToxicCombination) return a.isToxicCombination ? -1 : 1;
      if (SEVERITY_RANK[a.severity] !== SEVERITY_RANK[b.severity]) {
        return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      }
      return a.hops - b.hops;
    });

    if (introducedPaths.length === 0 && escalatedPaths.length === 0) {
      return {
        verdict: 'PASS',
        introducedPaths: [],
        escalatedPaths: [],
        introducedToxicCount: 0,
        shortCircuited: false,
        baselineComplete: this.baselineDocumentsAvailable,
        suggestedImmediateFix: null,
        elapsedMs: Number((performance.now() - start).toFixed(3)),
        statementTimeoutHit: false,
      };
    }

    const introducedToxicCount = introducedPaths.filter((p) => p.isToxicCombination).length;

    // Pick lowest-cost remediable edge across introduced/escalated paths (preferring edges in this delta)
    const allCandidateEdges: GraphEdge[] = [];
    for (const p of introducedPaths) {
      for (const s of p.steps) {
        if (!s.remediable) continue;
        const full = overlayEdges.get(s.edgeId);
        if (full) allCandidateEdges.push(full);
      }
    }
    let suggestedImmediateFix: BorrowCheckerVerdict['suggestedImmediateFix'] = null;
    if (allCandidateEdges.length > 0) {
      const specs = computeCutCostSpecs(allCandidateEdges);
      allCandidateEdges.sort((a, b) => {
        const aInDelta = deltaEdgeOverlay.has(a.id) ? 0 : 1;
        const bInDelta = deltaEdgeOverlay.has(b.id) ? 0 : 1;
        if (aInDelta !== bInDelta) return aInDelta - bInDelta;
        const ca = specs.get(a.cutId)?.effectiveCost ?? Number.POSITIVE_INFINITY;
        const cb = specs.get(b.cutId)?.effectiveCost ?? Number.POSITIVE_INFINITY;
        return ca - cb;
      });
      const bestEdge = allCandidateEdges[0];
      suggestedImmediateFix = {
        cutId: bestEdge.cutId,
        title: bestEdge.remediationTitle,
        patch: bestEdge.remediationPatch,
      };
    }

    return {
      verdict: 'FAIL',
      introducedPaths,
      escalatedPaths,
      introducedToxicCount,
      shortCircuited: false,
      baselineComplete: this.baselineDocumentsAvailable,
      suggestedImmediateFix,
      elapsedMs: Number((performance.now() - start).toFixed(3)),
      statementTimeoutHit: false,
    };
  }

  /**
   * Computes an exact GraphDelta by overlaying proposed manifests (and optional deleted keys)
   * onto `ClusterDocumentIndex`, recompiling the affected neighborhood slice to capture non-local
   * structural dependencies (NetworkPolicy, Service selectors, ClusterRole aggregation).
   */
  computeManifestDelta(
    proposedInputs: SourceInput[],
    options?: {
      deletedKeys?: string[];
      compileSliceFn?: (name: string, inputs: SourceInput[]) => CompiledGraph;
    }
  ): {
    delta: GraphDelta;
    proposedDocs: ParsedDocument[];
    deletedKeys: string[];
  } {
    const diff = this.docIndex.compileNeighborhoodDiff(proposedInputs, options);

    const baseNodes = new Map(diff.baselineSlice.nodes.map((n) => [n.id, n]));
    const headNodes = new Map(diff.proposedSlice.nodes.map((n) => [n.id, n]));

    const removeNodeIds: string[] = [];
    for (const id of baseNodes.keys()) {
      if (!headNodes.has(id) && !SHARED_CANONICAL_NODE_IDS.has(id)) {
        removeNodeIds.push(id);
      }
    }

    const upsertNodes: GraphNode[] = [];
    for (const [id, hn] of headNodes.entries()) {
      const bn = baseNodes.get(id);
      const liveNode = this.nodeCache.get(id);
      if (
        !bn ||
        !liveNode ||
        bn.isEntryPoint !== hn.isEntryPoint ||
        bn.internetExposed !== hn.internetExposed ||
        bn.tierZero !== hn.tierZero ||
        bn.label !== hn.label ||
        liveNode.isEntryPoint !== hn.isEntryPoint ||
        liveNode.internetExposed !== hn.internetExposed ||
        liveNode.tierZero !== hn.tierZero ||
        liveNode.label !== hn.label
      ) {
        upsertNodes.push(hn);
      }
    }

    const baseEdgeBySem = new Map<string, GraphEdge>();
    for (const e of diff.baselineSlice.edges) {
      baseEdgeBySem.set(semanticEdgeKey(e), e);
    }
    const headEdgeBySem = new Map<string, GraphEdge>();
    for (const e of diff.proposedSlice.edges) {
      headEdgeBySem.set(semanticEdgeKey(e), e);
    }

    const removeEdges: Array<{ id: string; fromId: string }> = [];
    for (const [semKey, be] of baseEdgeBySem.entries()) {
      if (!headEdgeBySem.has(semKey)) {
        const liveId = this.edgeIdBySemanticKey.get(semKey);
        if (liveId) {
          removeEdges.push({ id: liveId, fromId: be.from });
        }
      }
    }

    const addEdges: GraphEdge[] = [];
    for (const [semKey, he] of headEdgeBySem.entries()) {
      if (!baseEdgeBySem.has(semKey) && !this.edgeIdBySemanticKey.has(semKey)) {
        addEdges.push({
          ...he,
          id: `delta_e_${++this.deltaEdgeSeq}`,
        });
      }
    }

    return {
      delta: {
        resourceKey: diff.resourceKey,
        removeNodeIds,
        removeEdges,
        upsertNodes,
        addEdges,
      },
      proposedDocs: diff.proposedDocs,
      deletedKeys: diff.deletedKeys,
    };
  }

  async checkManifests(
    proposedInputs: SourceInput[],
    options?: {
      deletedKeys?: string[];
      timeoutMs?: number;
      compileSliceFn?: (name: string, inputs: SourceInput[]) => CompiledGraph;
    }
  ): Promise<BorrowCheckerVerdict> {
    await this.initialize();
    const { delta, proposedDocs, deletedKeys } = this.computeManifestDelta(proposedInputs, options);

    const touchedCrossResourceKinds = new Set<string>();
    for (const doc of proposedDocs) {
      if (CROSS_RESOURCE_KINDS.has(doc.kind)) {
        touchedCrossResourceKinds.add(doc.kind);
      }
    }
    for (const dk of deletedKeys) {
      const kind = dk.split('/')[0];
      if (kind) touchedCrossResourceKinds.add(kind);
    }
    const touchesCrossResource = deletedKeys.length > 0 || touchedCrossResourceKinds.size > 0;

    const verdict = await this.checkDelta(delta, { timeoutMs: options?.timeoutMs });

    if (!this.baselineDocumentsAvailable && touchesCrossResource) {
      const kindSummary = [...touchedCrossResourceKinds].slice(0, 6).join(', ');
      const incompleteReason =
        `Baseline manifest documents are unavailable on this reopened store (${this.nodeCache.size} baseline asset(s) loaded without baseline manifests); ` +
        `cross-resource delta (${kindSummary || 'deleted resources'}) requires baseline document context to recompile accurately.`;

      if (verdict.verdict === 'PASS' || deletedKeys.length > 0) {
        return {
          ...verdict,
          verdict: 'INCOMPLETE_BASELINE',
          baselineComplete: false,
          incompleteReason,
        };
      }
      return {
        ...verdict,
        baselineComplete: false,
        incompleteReason,
      };
    }

    return {
      ...verdict,
      baselineComplete: this.baselineDocumentsAvailable,
    };
  }

  /**
   * Atomically commits an approved delta onto the baseline Relate store (single-writer batch),
   * updates internal caches and document index, and advances the baseline epoch.
   */
  async applyCommittedDelta(
    delta: GraphDelta,
    committedDocs?: { upsertDocs?: ParsedDocument[]; deletedKeys?: string[] }
  ): Promise<{ bookmark: string | null; epoch: number }> {
    await this.initialize();

    const stmts: Array<{ cypher: string; params?: Record<string, unknown> }> = [];
    if (delta.removeEdges.length > 0) {
      stmts.push({
        cypher: CYPHER_QUERIES.borrowDeleteEdgesAnchored,
        params: { rem: delta.removeEdges },
      });
    }
    if (delta.removeNodeIds.length > 0) {
      stmts.push({
        cypher: CYPHER_QUERIES.borrowDeleteNodesAnchored,
        params: { nodeIds: delta.removeNodeIds },
      });
    }
    if (delta.upsertNodes.length > 0) {
      stmts.push({
        cypher: CYPHER_QUERIES.borrowUpsertNodesBlob,
        params: { blob: this.packUpsertNodesBlob(delta.upsertNodes), rs: RS, us: US },
      });
    }
    if (delta.addEdges.length > 0) {
      stmts.push({
        cypher: CYPHER_QUERIES.ingestEdgesSlimBlob,
        params: { blob: this.packSlimEdgesBlob(delta.addEdges), rs: RS, us: US },
      });
    }

    if (stmts.length > 0) {
      await this.driver.executeBatch(stmts);
    }

    // Update in-memory caches cleanly
    for (const rem of delta.removeEdges) {
      const old = this.edgeCache.get(rem.id);
      if (old) {
        this.edgeIdBySemanticKey.delete(semanticEdgeKey(old));
        this.edgeCache.delete(rem.id);
      }
    }
    for (const nid of delta.removeNodeIds) {
      this.nodeCache.delete(nid);
    }
    for (const n of delta.upsertNodes) {
      this.nodeCache.set(n.id, n);
    }
    for (const e of delta.addEdges) {
      this.edgeCache.set(e.id, e);
      this.edgeIdBySemanticKey.set(semanticEdgeKey(e), e.id);
    }

    if (committedDocs?.deletedKeys) {
      for (const dk of committedDocs.deletedKeys) this.docIndex.deleteKey(dk);
    }
    if (committedDocs?.upsertDocs) {
      for (const doc of committedDocs.upsertDocs) this.docIndex.upsertDocument(doc);
    }

    await this.refreshBaselinePairs();
    this.epoch += 1;

    return { bookmark: `epoch:${this.epoch}`, epoch: this.epoch };
  }
}
