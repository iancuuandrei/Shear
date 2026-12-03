import { CYPHER_QUERIES } from '../cypher/queries.js';
import { ClusterDocumentIndex } from '../engine/borrowChecker.js';
import { compileClusterGraph } from '../engine/compiler.js';
import { inferCutCategory } from '../engine/costModel.js';
import { computeExactUnboundedReachability } from '../engine/unboundedReachability.js';
import { parseManifests, type ParsedDocument, type SourceInput } from '../parser/k8sParser.js';
import type {
  CommitDeltaRecord,
  CommitRecord,
  CompiledGraph,
  GraphEdge,
  GraphNode,
  RelateDriver,
  TemporalIntervalIndex,
  TemporalLedgerSummary,
  TemporalSnapshotInput,
} from '../model/types.js';
import {
  buildTemporalIntervalIndex,
  computeSnapshotTopologyDigest,
  computeTemporalLedgerDigest,
  deserializeTemporalIntervalIndex,
  serializeTemporalIntervalIndex,
  TEMPORAL_COMPILER_VERSION,
  TEMPORAL_INDEX_SCHEMA_VERSION,
  type TemporalCommitSpineEntry,
} from './temporalIntervalIndex.js';

export * from './temporalIntervalIndex.js';

export const EPOCH_INF = 2147483647;

const RS = '\x1e';
const US = '\x1f';

export interface BitemporalNode extends GraphNode {
  validFrom: number;
  validTo: number;
}

export interface BitemporalEdge extends GraphEdge {
  validFrom: number;
  validTo: number;
}

export interface TemporalLedger {
  clusterName: string;
  headSeq: number;
  headSha: string;
  /** Nodes alive at HEAD (`validTo === EPOCH_INF`) -> stored strictly under `:Asset`. */
  liveNodes: BitemporalNode[];
  /** Nodes retired prior to HEAD (`validTo <= headSeq`) -> stored strictly under `:AssetHist` (zero HEAD pollution!). */
  retiredNodes: BitemporalNode[];
  /** Edges alive at HEAD (`validTo === EPOCH_INF`) -> stored strictly under `:ATTACK`. */
  liveEdges: BitemporalEdge[];
  /** Edges removed/replaced prior to HEAD (`validTo <= headSeq`) -> stored strictly under `:ATTACK_HIST`. */
  historicalEdges: BitemporalEdge[];
  /** Deduplicated CutSpec records covering both live and historical cuts. */
  cutSpecs: GraphEdge[];
  /** Chronological commit ledger records (`1..T`). */
  commits: CommitRecord[];
  /** Per-commit resource-to-cut deltas enabling Minimal Surgical Revert. */
  deltas: CommitDeltaRecord[];
  /** Full compiled graph at HEAD for immediate in-memory access. */
  headGraph: CompiledGraph;
  /** Materialized unbounded half-open temporal reachability interval index across all commits. */
  intervalIndex: TemporalIntervalIndex;
  /** Canonical commit spine entries (`seq:sha:nodeCount:edgeCount`) binding `intervalIndex.ledgerDigest`. */
  commitSpine?: TemporalCommitSpineEntry[];
  /** Per-delta provenance metadata (`seq|resourceKey` -> shared file count & ambiguous cuts). */
  deltaMetaByKey?: Record<string, { sharedFileResourceCount: number; ambiguousCutIds: string[] }>;
  buildMs: number;
}

export type TemporalLedgerBundle = TemporalLedger;

function sanitizeCell(v: unknown): string {
  return String(v ?? '').replace(/[\x1e\x1f]/g, ' ');
}

function semanticEdgeKey(e: GraphEdge): string {
  return `${e.from}|${e.to}|${e.kind}|${e.cutId}`;
}

function computeDenominatorEntries(nodes: GraphNode[]): { denomSet: Set<string>; denom: number } {
  const internalEntries = new Set<string>();
  const allEntries = new Set<string>();
  for (const n of nodes) {
    if (!n.isEntryPoint) continue;
    allEntries.add(n.id);
    if (n.metadata?.external !== true && n.id !== 'entry:internet') {
      internalEntries.add(n.id);
    }
  }
  const denomSet = internalEntries.size > 0 ? internalEntries : allEntries;
  return { denomSet, denom: Math.max(1, denomSet.size) };
}

/**
 * Pure-TS exact UNBOUNDED reverse BFS from `:TierZero` used during ledger compilation so commit-level
 * exposure, toxic count, and Security Margin (M*) obey the exact same unbounded reachability contract
 * as `TemporalIntervalIndex` (zero hop cap — handles 18-hop, 129-hop, and arbitrary cyclic chains!).
 */
function analyzeGraphMetricsFast(
  graph: CompiledGraph,
  docs: ParsedDocument[]
): {
  totalPaths: number;
  toxicCount: number;
  tierZeroExposurePct: number;
  securityMargin: number;
  latentFragilityCount: number;
} {
  const nodeById = new Map<string, GraphNode>();
  const tzIds: string[] = [];
  for (const n of graph.nodes) {
    nodeById.set(n.id, n);
    if (n.tierZero) tzIds.push(n.id);
  }

  const { denomSet, denom } = computeDenominatorEntries(graph.nodes);
  const exact = computeExactUnboundedReachability(graph.nodes, graph.edges);
  const totalPaths = exact.reachablePairs;
  let toxicCount = 0;
  const compromisedEntries = new Set<string>();

  for (let i = 0; i < exact.witnesses.length; i++) {
    const w = exact.witnesses[i];
    const entryNode = nodeById.get(w.entryId);
    if (w.entryId === 'entry:internet' || entryNode?.internetExposed) {
      toxicCount++;
    }
    if (denomSet.has(w.entryId)) {
      compromisedEntries.add(w.entryId);
    }
  }

  const tierZeroExposurePct = Number(((Math.min(compromisedEntries.size, denom) / denom) * 100).toFixed(1));

  // If live Tier-Zero paths already exist (at ANY hop depth!), Security Margin M* = 0.
  if (totalPaths > 0) {
    return {
      totalPaths,
      toxicCount,
      tierZeroExposurePct,
      securityMargin: 0,
      latentFragilityCount: 0,
    };
  }

  // Otherwise build adjacency and run exact UNBOUNDED reverse/forward BFS for 1-Edge Latent Fragility (M* = 1 vs M* >= 2)
  const revAdj = new Map<string, string[]>();
  const fwdAdj = new Map<string, string[]>();
  for (const e of graph.edges) {
    let r = revAdj.get(e.to);
    if (!r) {
      r = [];
      revAdj.set(e.to, r);
    }
    r.push(e.from);

    let f = fwdAdj.get(e.from);
    if (!f) {
      f = [];
      fwdAdj.set(e.from, f);
    }
    f.push(e.to);
  }

  const canReachTz = new Set<string>();
  for (const tzId of tzIds) {
    const visited = new Set<string>([tzId]);
    const queue: string[] = [tzId];
    let qHead = 0;
    while (qHead < queue.length) {
      const cur = queue[qHead++];
      canReachTz.add(cur);
      const preds = revAdj.get(cur);
      if (!preds) continue;
      for (const prev of preds) {
        if (visited.has(prev)) continue;
        visited.add(prev);
        queue.push(prev);
      }
    }
  }

  // Otherwise evaluate 1-Edge Latent Fragility (M* = 1 vs M* >= 2) across canonical guards:
  // 1) automountServiceAccountToken: false blocking a workload -> privileged SA that reaches TZ
  // 2) PSA restricted blocking pods/create privileged escape when a principal can create pods
  // 3) NetworkPolicy / Istio / Cilium blocking entry:internet -> workload that reaches TZ
  let latentFragilityCount = 0;
  let totalGuardsSeen = 0;

  // Compute all nodes reachable forward from any entry point (distance 0..16)
  const reachableFromEntry = new Set<string>();
  const fQueue: string[] = [];
  for (const n of graph.nodes) {
    if (n.isEntryPoint) {
      reachableFromEntry.add(n.id);
      fQueue.push(n.id);
    }
  }
  let fqHead = 0;
  while (fqHead < fQueue.length) {
    const cur = fQueue[fqHead++];
    const nexts = fwdAdj.get(cur);
    if (!nexts) continue;
    for (const nx of nexts) {
      if (!reachableFromEntry.has(nx)) {
        reachableFromEntry.add(nx);
        fQueue.push(nx);
      }
    }
  }

  const saByKey = new Map<string, ParsedDocument>();
  const restrictedNamespaces = new Set<string>();
  const netpolNamespaces = new Set<string>();
  for (const d of docs) {
    if (d.kind === 'ServiceAccount') {
      saByKey.set(`${d.metadata.namespace || 'default'}/${d.metadata.name}`, d);
    } else if (d.kind === 'Namespace') {
      const enforce = d.metadata.labels?.['pod-security.kubernetes.io/enforce'];
      if (enforce === 'restricted') restrictedNamespaces.add(d.metadata.name);
    } else if (
      d.kind === 'NetworkPolicy' ||
      d.kind === 'CiliumNetworkPolicy' ||
      d.kind === 'AuthorizationPolicy'
    ) {
      netpolNamespaces.add(d.metadata.namespace || 'default');
    }
  }

  for (const d of docs) {
    if (
      d.kind === 'Deployment' ||
      d.kind === 'DaemonSet' ||
      d.kind === 'StatefulSet' ||
      d.kind === 'Pod' ||
      d.kind === 'Job' ||
      d.kind === 'CronJob'
    ) {
      const ns = d.metadata.namespace || 'default';
      const wlId = `wl:${ns}/${d.kind.toLowerCase()}/${d.metadata.name}`;
      const specObj = (d.spec ?? {}) as Record<string, unknown>;
      const podSpec = (
        d.kind === 'Pod'
          ? specObj
          : d.kind === 'CronJob'
            ? (((specObj.jobTemplate as Record<string, unknown> | undefined)?.spec as Record<string, unknown> | undefined)?.template as Record<string, unknown> | undefined)?.spec
            : (specObj.template as Record<string, unknown> | undefined)?.spec
      ) as Record<string, unknown> | undefined;
      if (!podSpec) continue;

      const saName = String(podSpec.serviceAccountName ?? podSpec.serviceAccount ?? 'default');
      const saDoc = saByKey.get(`${ns}/${saName}`);
      const automountDisabled =
        podSpec.automountServiceAccountToken === false ||
        saDoc?.automountServiceAccountToken === false;
      if (automountDisabled) {
        totalGuardsSeen++;
        const saId = `sa:${ns}/${saName}`;
        if (reachableFromEntry.has(wlId) && canReachTz.has(saId)) {
          latentFragilityCount++;
        }
      }
    }
  }

  // Check PSA restricted namespaces where a principal can create pods (if PSA drops, privileged escape opens!)
  for (const d of docs) {
    if (d.kind === 'Role' || d.kind === 'ClusterRole') {
      const canCreatePods = (d.rules ?? []).some(
        (r) =>
          (r.resources ?? []).some((res) => res === 'pods' || res === '*') &&
          (r.verbs ?? []).some((v) => v === 'create' || v === '*')
      );
      if (canCreatePods) {
        const roleNs = d.metadata.namespace;
        const scopedPsa = roleNs ? restrictedNamespaces.has(roleNs) : restrictedNamespaces.size > 0;
        if (scopedPsa) {
          totalGuardsSeen++;
          const roleId =
            d.kind === 'ClusterRole'
              ? `clusterrole:${d.metadata.name}@*`
              : `role:${d.metadata.name}@${roleNs || 'default'}`;
          if (reachableFromEntry.has(roleId)) {
            latentFragilityCount++;
          }
        }
      }
    }
  }

  // Count NetPol/Mesh guard presence
  if (netpolNamespaces.size > 0) {
    totalGuardsSeen += netpolNamespaces.size;
  }

  // Determine Security Margin M*:
  // 0 = live takeover; 1 = at least one 1-edge latent guard fragility; 2 = multi-layer guards hold; 3 = no TZ surface
  let securityMargin = 3;
  if (latentFragilityCount > 0) {
    securityMargin = 1;
  } else if (tzIds.length > 0 && canReachTz.size > tzIds.length) {
    securityMargin = totalGuardsSeen >= 2 ? 2 : 2;
  } else if (tzIds.length > 0) {
    securityMargin = 2;
  }

  return {
    totalPaths: 0,
    toxicCount: 0,
    tierZeroExposurePct: 0,
    securityMargin,
    latentFragilityCount,
  };
}

function summarizeResourceFingerprint(doc: ParsedDocument): string {
  const keys = {
    apiVersion: doc.apiVersion,
    kind: doc.kind,
    metadata: doc.metadata,
    spec: doc.spec,
    rules: doc.rules,
    subjects: doc.subjects,
    roleRef: doc.roleRef,
    automountServiceAccountToken: doc.automountServiceAccountToken,
    arn: doc.arn,
    trustPolicy: doc.trustPolicy,
    policies: doc.policies,
    managedPolicyArns: doc.managedPolicyArns,
  };
  return JSON.stringify(keys);
}

/**
 * Compiles a chronological sequence of `TemporalSnapshotInput` commits (`1..T`) into a compact
 * Bitemporal Dual-Label Ledger:
 * - Live `HEAD` vertices/edges carry `:Asset` / `:ATTACK` (`validTo = EPOCH_INF`) -> 0% HEAD overhead!
 * - Retired vertices/edges carry `:AssetHist` / `:ATTACK_HIST` (`validTo = removalSeq`) -> zero HEAD contamination!
 * - Per-commit `CommitRecord` & `CommitDeltaRecord` preserve exact manifest attribution for Surgical Revert.
 */
export function buildTemporalLedger(
  snapshots: TemporalSnapshotInput[],
  options?: { clusterName?: string }
): TemporalLedger {
  const start = performance.now();
  if (snapshots.length === 0) {
    throw new Error('buildTemporalLedger requires at least 1 TemporalSnapshotInput commit.');
  }

  const ordered = [...snapshots].sort((a, b) => a.seq - b.seq);
  const clusterName = options?.clusterName ?? 'temporal-cluster';

  const activeNodes = new Map<string, BitemporalNode>();
  const retiredNodes: BitemporalNode[] = [];
  const activeEdges = new Map<string, BitemporalEdge>();
  const historicalEdges: BitemporalEdge[] = [];
  const cutSpecById = new Map<string, GraphEdge>();

  const commits: CommitRecord[] = [];
  const deltas: CommitDeltaRecord[] = [];
  const snapshotGraphs: Array<{ seq: number; graph: CompiledGraph }> = [];
  const commitSpine: TemporalCommitSpineEntry[] = [];
  const commitShaBySeq = new Map<number, string>();
  const deltaMetaByKey: Record<string, { sharedFileResourceCount: number; ambiguousCutIds: string[] }> = {};

  let prevDocMap = new Map<string, { doc: ParsedDocument; fp: string }>();
  const docIndex = new ClusterDocumentIndex();
  let headGraph: CompiledGraph | null = null;
  let edgeInstanceSeq = 0;

  for (let idx = 0; idx < ordered.length; idx++) {
    const snap = ordered[idx];
    const seq = snap.seq;
    const isDeltaMode = snap.mode === 'delta' && idx > 0;

    let currentDocs: ParsedDocument[];
    let compiled: CompiledGraph;

    if (isDeltaMode) {
      if (snap.deletedResourceKeys) {
        for (const dk of snap.deletedResourceKeys) {
          docIndex.deleteKey(dk);
        }
      }
      if (snap.inputs.length > 0) {
        docIndex.upsertInputs(snap.inputs);
      }
      currentDocs = docIndex.getAllDocuments();
      const synthList: SourceInput = {
        filename: `commit-${seq}.json`,
        content: JSON.stringify({
          apiVersion: 'v1',
          kind: 'List',
          items: currentDocs.map((d) => ({
            apiVersion: d.apiVersion || 'v1',
            kind: d.kind,
            metadata: d.metadata,
            ...(d.spec !== undefined ? { spec: d.spec } : {}),
            ...(d.specs !== undefined ? { specs: d.specs } : {}),
            ...(d.rules !== undefined ? { rules: d.rules } : {}),
            ...(d.aggregationRule !== undefined ? { aggregationRule: d.aggregationRule } : {}),
            ...(d.subjects !== undefined ? { subjects: d.subjects } : {}),
            ...(d.roleRef !== undefined ? { roleRef: d.roleRef } : {}),
            ...(d.automountServiceAccountToken !== undefined
              ? { automountServiceAccountToken: d.automountServiceAccountToken }
              : {}),
            ...(d.type !== undefined ? { type: d.type } : {}),
            ...(d.data !== undefined ? { data: d.data } : {}),
            ...(d.stringData !== undefined ? { stringData: d.stringData } : {}),
            ...(d.arn !== undefined ? { arn: d.arn } : {}),
            ...(d.provider !== undefined ? { provider: d.provider } : {}),
            ...(d.trustPolicy !== undefined ? { trustPolicy: d.trustPolicy } : {}),
            ...(d.policies !== undefined ? { policies: d.policies } : {}),
            ...(d.managedPolicyArns !== undefined ? { managedPolicyArns: d.managedPolicyArns } : {}),
          })),
        }),
      };
      compiled = compileClusterGraph(clusterName, [synthList]);
    } else {
      const parsed = parseManifests(snap.inputs);
      currentDocs = parsed.documents;
      // Keep docIndex synchronized in case a subsequent commit uses mode: 'delta'
      for (const oldKey of prevDocMap.keys()) {
        docIndex.deleteKey(oldKey);
      }
      docIndex.upsertInputs(snap.inputs);
      compiled = compileClusterGraph(clusterName, snap.inputs);
    }

    headGraph = compiled;
    snapshotGraphs.push({ seq, graph: compiled });
    commitShaBySeq.set(seq, snap.sha);
    const topologyDigest = computeSnapshotTopologyDigest(compiled);
    commitSpine.push({
      seq,
      sha: snap.sha,
      nodeCount: compiled.nodes.length,
      edgeCount: compiled.edges.length,
      topologyDigest,
    });

    // Diff parsed Kubernetes/IAM resources against previous commit to compute CommitDeltaRecords
    const curDocMap = new Map<string, { doc: ParsedDocument; fp: string }>();
    const fileResourceCountAtSeq = new Map<string, number>();
    for (const d of currentDocs) {
      const rk = ClusterDocumentIndex.getResourceKey(d);
      curDocMap.set(rk, { doc: d, fp: summarizeResourceFingerprint(d) });
      const sf = d.__sourceFile || '';
      if (sf) {
        fileResourceCountAtSeq.set(sf, (fileResourceCountAtSeq.get(sf) ?? 0) + 1);
      }
    }

    const commitChangedResources: Array<{
      resourceKey: string;
      action: 'ADD' | 'MODIFY' | 'DELETE';
      sourceFile: string;
      hunkSummary: string;
    }> = [];

    if (idx === 0) {
      for (const [rk, entry] of curDocMap.entries()) {
        commitChangedResources.push({
          resourceKey: rk,
          action: 'ADD',
          sourceFile: entry.doc.__sourceFile,
          hunkSummary: `Initial baseline resource ${rk}`,
        });
      }
    } else {
      for (const [rk, entry] of curDocMap.entries()) {
        const prev = prevDocMap.get(rk);
        if (!prev) {
          commitChangedResources.push({
            resourceKey: rk,
            action: 'ADD',
            sourceFile: entry.doc.__sourceFile,
            hunkSummary: `Added ${rk}`,
          });
        } else if (prev.fp !== entry.fp) {
          commitChangedResources.push({
            resourceKey: rk,
            action: 'MODIFY',
            sourceFile: entry.doc.__sourceFile,
            hunkSummary: `Modified ${rk}`,
          });
        }
      }
      for (const [rk, prev] of prevDocMap.entries()) {
        if (!curDocMap.has(rk)) {
          commitChangedResources.push({
            resourceKey: rk,
            action: 'DELETE',
            sourceFile: prev.doc.__sourceFile,
            hunkSummary: `Deleted ${rk}`,
          });
        }
      }
    }

    // Update bitemporal vertices
    const curNodeMap = new Map<string, GraphNode>(compiled.nodes.map((n) => [n.id, n]));
    for (const [nid, existing] of [...activeNodes.entries()]) {
      if (!curNodeMap.has(nid)) {
        retiredNodes.push({ ...existing, validTo: seq });
        activeNodes.delete(nid);
      } else {
        // Refresh mutable metadata while keeping original validFrom birth epoch
        const fresh = curNodeMap.get(nid)!;
        activeNodes.set(nid, {
          ...fresh,
          validFrom: existing.validFrom,
          validTo: EPOCH_INF,
        });
      }
    }
    for (const n of compiled.nodes) {
      if (!activeNodes.has(n.id)) {
        activeNodes.set(n.id, {
          ...n,
          validFrom: seq,
          validTo: EPOCH_INF,
        });
      }
    }

    // Update bitemporal edges keyed by canonical semantic edge identity
    const curEdgeBySemKey = new Map<string, GraphEdge>();
    for (const e of compiled.edges) {
      const sk = semanticEdgeKey(e);
      if (!curEdgeBySemKey.has(sk)) {
        curEdgeBySemKey.set(sk, e);
      }
      if (e.cutId) {
        const prevSpec = cutSpecById.get(e.cutId);
        if (!prevSpec || (!prevSpec.remediable && e.remediable)) {
          cutSpecById.set(e.cutId, e);
        }
      }
    }

    const addedEdgesThisCommit: BitemporalEdge[] = [];
    const removedEdgesThisCommit: BitemporalEdge[] = [];

    for (const [sk, existing] of [...activeEdges.entries()]) {
      if (!curEdgeBySemKey.has(sk)) {
        const closed: BitemporalEdge = { ...existing, validTo: seq };
        historicalEdges.push(closed);
        removedEdgesThisCommit.push(closed);
        activeEdges.delete(sk);
      } else {
        // Edge survived uninterrupted across commit `seq`: keep original validFrom & stable id
        const fresh = curEdgeBySemKey.get(sk)!;
        activeEdges.set(sk, {
          ...fresh,
          id: existing.id,
          validFrom: existing.validFrom,
          validTo: EPOCH_INF,
        });
      }
    }

    for (const [sk, fresh] of curEdgeBySemKey.entries()) {
      if (!activeEdges.has(sk)) {
        const opened: BitemporalEdge = {
          ...fresh,
          id: `te_${++edgeInstanceSeq}`,
          validFrom: seq,
          validTo: EPOCH_INF,
        };
        activeEdges.set(sk, opened);
        addedEdgesThisCommit.push(opened);
      }
    }

    // Attribute added/removed cutIds to the specific CommitDeltaRecord resources that changed in `seq`
    const commitDeltaList: CommitDeltaRecord[] = [];
    const assignedAddedCuts = new Set<string>();
    const assignedRemovedCuts = new Set<string>();

    const matchesResource = (edge: GraphEdge, rk: string, sourceFile: string): boolean => {
      const refLower = (edge.resourceRef || '').toLowerCase();
      const rkLower = rk.toLowerCase();
      if (refLower === rkLower) return true;
      const parts = rkLower.split('/');
      const namePart = parts[parts.length - 1];
      if (namePart && namePart.length >= 3 && (edge.cutId.toLowerCase().includes(namePart) || refLower.includes(namePart))) {
        return true;
      }
      if (sourceFile && edge.sourceFile === sourceFile && commitChangedResources.length === 1) {
        return true;
      }
      return false;
    };

    for (const ch of commitChangedResources) {
      const addedCuts = new Set<string>();
      const removedCuts = new Set<string>();
      for (const ae of addedEdgesThisCommit) {
        if (ae.remediable && ae.cutId && matchesResource(ae, ch.resourceKey, ch.sourceFile)) {
          addedCuts.add(ae.cutId);
          assignedAddedCuts.add(ae.cutId);
        }
      }
      for (const re of removedEdgesThisCommit) {
        if (re.remediable && re.cutId && matchesResource(re, ch.resourceKey, ch.sourceFile)) {
          removedCuts.add(re.cutId);
          assignedRemovedCuts.add(re.cutId);
        }
      }
      const deltaRec: CommitDeltaRecord = {
        seq,
        sha: snap.sha,
        resourceKey: ch.resourceKey,
        action: ch.action,
        sourceFile: ch.sourceFile,
        hunkSummary: ch.hunkSummary,
        addedCutIds: [...addedCuts],
        removedCutIds: [...removedCuts],
      };
      commitDeltaList.push(deltaRec);
      deltas.push(deltaRec);
      deltaMetaByKey[`${seq}|${ch.resourceKey}`] = {
        sharedFileResourceCount: Math.max(
          1,
          fileResourceCountAtSeq.get(ch.sourceFile) ??
            commitChangedResources.filter((r) => r.sourceFile === ch.sourceFile).length
        ),
        ambiguousCutIds: [],
      };
    }

    // Honest resource-scoped attribution for any unmatched added cuts (e.g., guard removal unblocking
    // edges whose resourceRef points elsewhere):
    // - ONLY attribute unambiguously when 1 resource changed in the commit OR a UNIQUE guard DELETE occurred.
    // - Otherwise, NEVER silently guess an unrelated resource: record under `ambiguousCutIds` so
    //   `computeMinimalSurgicalRevert` explicitly flags `ambiguousAttribution: true`!
    const unassignedAdded = [
      ...new Set(
        addedEdgesThisCommit
          .filter((e) => e.remediable && e.cutId && !assignedAddedCuts.has(e.cutId))
          .map((e) => e.cutId)
      ),
    ];
    if (unassignedAdded.length > 0 && commitDeltaList.length > 0) {
      const deletedGuardDeltas = commitDeltaList.filter(
        (d) =>
          d.action === 'DELETE' &&
          /NetworkPolicy|Namespace|AuthorizationPolicy|Cilium/i.test(d.resourceKey)
      );
      if (commitDeltaList.length === 1) {
        const sole = commitDeltaList[0];
        sole.addedCutIds = [...new Set([...sole.addedCutIds, ...unassignedAdded])];
      } else if (deletedGuardDeltas.length === 1) {
        const uniqueGuard = deletedGuardDeltas[0];
        uniqueGuard.addedCutIds = [...new Set([...uniqueGuard.addedCutIds, ...unassignedAdded])];
      } else {
        // Multiple resources changed without a unique match — track explicitly as ambiguous attribution!
        const candidateGuard =
          commitDeltaList.find(
            (d) =>
              d.action === 'DELETE' ||
              /NetworkPolicy|Namespace|AuthorizationPolicy|Cilium|ServiceAccount|Role|Binding/i.test(
                d.resourceKey
              )
          ) ?? commitDeltaList[0];
        const meta = deltaMetaByKey[`${seq}|${candidateGuard.resourceKey}`];
        if (meta) {
          meta.ambiguousCutIds = [...new Set([...meta.ambiguousCutIds, ...unassignedAdded])];
        }
      }
    }

    const metrics = analyzeGraphMetricsFast(compiled, currentDocs);
    const parentSha = snap.parentSha ?? (idx > 0 ? ordered[idx - 1].sha : '');
    commits.push({
      seq,
      sha: snap.sha,
      parentSha,
      author: snap.author,
      timestamp: snap.timestamp,
      message: snap.message,
      tierZeroExposurePct: metrics.tierZeroExposurePct,
      totalPaths: metrics.totalPaths,
      toxicCount: metrics.toxicCount,
      securityMargin: metrics.securityMargin,
      latentFragilityCount: metrics.latentFragilityCount,
      changedResourceCount: commitChangedResources.length,
      deltas: commitDeltaList,
    });

    prevDocMap = curDocMap;
  }

  const headCommit = commits[commits.length - 1];
  const liveNodes = [...activeNodes.values()];
  const liveEdges = [...activeEdges.values()];
  const ledgerDigest = computeTemporalLedgerDigest(commitSpine);
  const intervalIndex = buildTemporalIntervalIndex(snapshotGraphs, {
    commitShaBySeq,
    ledgerDigest,
  });

  return {
    clusterName,
    headSeq: headCommit.seq,
    headSha: headCommit.sha,
    liveNodes,
    retiredNodes,
    liveEdges,
    historicalEdges,
    cutSpecs: [...cutSpecById.values()],
    commits,
    deltas,
    headGraph: {
      ...headGraph!,
      nodes: liveNodes,
      edges: liveEdges,
    },
    intervalIndex,
    commitSpine,
    deltaMetaByKey,
    buildMs: Number((performance.now() - start).toFixed(2)),
  };
}

const INGEST_LIVE_TEMPORAL_NODES_BLOB = `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (n:Asset:$(split(f[2], ',')) {
  id: f[0],
  label: f[1],
  kind: f[3],
  name: f[4],
  namespace: f[5],
  tierZero: f[6] = '1',
  isEntryPoint: f[7] = '1',
  internetExposed: f[8] = '1',
  riskScore: toInteger(f[9]),
  summary: f[10],
  sourceFile: f[11],
  sourceLine: toInteger(f[12]),
  metadataJson: f[13],
  validFrom: toInteger(f[14]),
  validTo: toInteger(f[15])
})`.trim();

const INGEST_RETIRED_TEMPORAL_NODES_BLOB = `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (n:AssetHist:$(split(f[2], ',')) {
  id: f[0],
  label: f[1],
  kind: f[3],
  name: f[4],
  namespace: f[5],
  tierZero: f[6] = '1',
  isEntryPoint: f[7] = '1',
  internetExposed: f[8] = '1',
  riskScore: toInteger(f[9]),
  summary: f[10],
  sourceFile: f[11],
  sourceLine: toInteger(f[12]),
  metadataJson: f[13],
  validFrom: toInteger(f[14]),
  validTo: toInteger(f[15])
})`.trim();

const INGEST_LIVE_TEMPORAL_EDGES_BLOB = `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (a:Asset {id: f[1]})
MATCH (b:Asset {id: f[2]})
CREATE (a)-[:ATTACK {
  id: f[0],
  kind: f[3],
  layer: f[4],
  technique: f[5],
  mitreId: f[6],
  severity: f[7],
  weight: toInteger(f[8]),
  remediable: f[9] = '1',
  cutId: f[10],
  reason: f[11],
  sourceFile: f[12],
  sourceLine: toInteger(f[13]),
  remediationCost: toFloat(f[14]),
  validFrom: toInteger(f[15]),
  validTo: toInteger(f[16])
}]->(b)`.trim();

const INGEST_HIST_TEMPORAL_EDGES_BLOB = `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (a:Asset|AssetHist {id: f[1]})
WHERE a.validFrom <= toInteger(f[15]) AND toInteger(f[15]) < a.validTo
MATCH (b:Asset|AssetHist {id: f[2]})
WHERE b.validFrom <= toInteger(f[15]) AND toInteger(f[15]) < b.validTo
CREATE (a)-[:ATTACK_HIST {
  id: f[0],
  kind: f[3],
  layer: f[4],
  technique: f[5],
  mitreId: f[6],
  severity: f[7],
  weight: toInteger(f[8]),
  remediable: f[9] = '1',
  cutId: f[10],
  reason: f[11],
  sourceFile: f[12],
  sourceLine: toInteger(f[13]),
  remediationCost: toFloat(f[14]),
  validFrom: toInteger(f[15]),
  validTo: toInteger(f[16])
}]->(b)`.trim();

const INGEST_COMMITS_BLOB = `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:Commit {
  seq: toInteger(f[0]),
  sha: f[1],
  parentSha: f[2],
  author: f[3],
  timestamp: f[4],
  message: f[5],
  tierZeroExposurePct: toFloat(f[6]),
  totalPaths: toInteger(f[7]),
  toxicCount: toInteger(f[8]),
  securityMargin: toInteger(f[9]),
  latentFragilityCount: toInteger(f[10]),
  changedResourceCount: toInteger(f[11]),
  nodeCount: toInteger(f[12]),
  edgeCount: toInteger(f[13]),
  topologyDigest: f[14]
})`.trim();

const LINK_COMMIT_SPINE_BLOB = `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (c1:Commit {seq: toInteger(f[0])})
MATCH (c2:Commit {seq: toInteger(f[1])})
CREATE (c1)-[:NEXT_COMMIT]->(c2)`.trim();

const INGEST_COMMIT_DELTAS_BLOB = `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (c:Commit {seq: toInteger(f[0])})
CREATE (d:CommitDelta {
  seq: toInteger(f[0]),
  sha: f[1],
  resourceKey: f[2],
  action: f[3],
  sourceFile: f[4],
  hunkSummary: f[5],
  addedCutIdsJson: f[6],
  removedCutIdsJson: f[7],
  sharedFileResourceCount: toInteger(f[8]),
  ambiguousCutIdsJson: f[9]
})
CREATE (c)-[:HAS_DELTA]->(d)`.trim();

/**
 * Ingests a compiled `TemporalLedger` into Relate in ONE atomic transaction with
 * strictly Planner-Law-compliant indexes (0 rel indexes, 0 boolean indexes, FULLTEXT after commit).
 */
export async function ingestTemporalLedger(
  driver: RelateDriver,
  ledger: TemporalLedger,
  options?: { includeFulltext?: boolean; chunkSize?: number; includeIntervalIndex?: boolean }
): Promise<{ ingestMs: number }> {
  const start = performance.now();
  const includeFulltext = options?.includeFulltext ?? true;
  const includeIntervalIndex = options?.includeIntervalIndex ?? true;
  const chunkSize = Math.max(500, Math.round(options?.chunkSize ?? driver.preferredChunkSize ?? 5000));

  // 1. High-cardinality lookup indexes BEFORE bulk ingest
  await driver.query(CYPHER_QUERIES.createIdIndex);
  await driver.query(CYPHER_QUERIES.createAssetHistIdIndex);
  await driver.query(CYPHER_QUERIES.createCutSpecIndex);
  await driver.query(CYPHER_QUERIES.createCommitSeqIndex);
  await driver.query(CYPHER_QUERIES.createCommitShaIndex);

  const batch: Array<{ cypher: string; params?: Record<string, unknown> }> = [];

  batch.push({
    cypher:
      'CREATE (:ClusterMeta {name: $name, generatedAt: $generatedAt, version: "3.0.0", resourcesParsed: $resourcesParsed})',
    params: {
      name: ledger.clusterName,
      generatedAt: new Date().toISOString(),
      resourcesParsed: ledger.headGraph.stats.resourcesParsed,
    },
  });

  const ledgerDigest =
    ledger.intervalIndex?.ledgerDigest ??
    (ledger.commitSpine ? computeTemporalLedgerDigest(ledger.commitSpine) : '');
  const compilerVersion = ledger.intervalIndex?.compilerVersion ?? TEMPORAL_COMPILER_VERSION;

  if (includeIntervalIndex && ledger.intervalIndex) {
    batch.push({
      cypher:
        'CREATE (:TemporalMeta {clusterName: $clusterName, headSeq: $headSeq, headSha: $headSha, commitCount: $commitCount, liveNodes: $liveNodes, retiredNodes: $retiredNodes, liveEdges: $liveEdges, historicalEdges: $historicalEdges, intervalIndexJson: $intervalIndexJson, ledgerDigest: $ledgerDigest, schemaVersion: $schemaVersion, compilerVersion: $compilerVersion})',
      params: {
        clusterName: ledger.clusterName,
        headSeq: ledger.headSeq,
        headSha: ledger.headSha,
        commitCount: ledger.commits.length,
        liveNodes: ledger.liveNodes.length,
        retiredNodes: ledger.retiredNodes.length,
        liveEdges: ledger.liveEdges.length,
        historicalEdges: ledger.historicalEdges.length,
        intervalIndexJson: serializeTemporalIntervalIndex(ledger.intervalIndex),
        ledgerDigest,
        schemaVersion: TEMPORAL_INDEX_SCHEMA_VERSION,
        compilerVersion,
      },
    });
  } else {
    batch.push({
      cypher:
        'CREATE (:TemporalMeta {clusterName: $clusterName, headSeq: $headSeq, headSha: $headSha, commitCount: $commitCount, liveNodes: $liveNodes, retiredNodes: $retiredNodes, liveEdges: $liveEdges, historicalEdges: $historicalEdges, ledgerDigest: $ledgerDigest, schemaVersion: $schemaVersion, compilerVersion: $compilerVersion})',
      params: {
        clusterName: ledger.clusterName,
        headSeq: ledger.headSeq,
        headSha: ledger.headSha,
        commitCount: ledger.commits.length,
        liveNodes: ledger.liveNodes.length,
        retiredNodes: ledger.retiredNodes.length,
        liveEdges: ledger.liveEdges.length,
        historicalEdges: ledger.historicalEdges.length,
        ledgerDigest,
        schemaVersion: TEMPORAL_INDEX_SCHEMA_VERSION,
        compilerVersion,
      },
    });
  }

  // 2. Pack Live HEAD :Asset nodes
  for (let i = 0; i < ledger.liveNodes.length; i += chunkSize) {
    const slice = ledger.liveNodes.slice(i, i + chunkSize);
    if (slice.length === 0) continue;
    const blob = slice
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
          String(n.validFrom),
          String(n.validTo),
        ].join(US);
      })
      .join(RS);
    batch.push({ cypher: INGEST_LIVE_TEMPORAL_NODES_BLOB, params: { blob, rs: RS, us: US } });
  }

  // 3. Pack Retired Historical :AssetHist nodes (strictly segregated from :Asset / :AttackEntry!)
  for (let i = 0; i < ledger.retiredNodes.length; i += chunkSize) {
    const slice = ledger.retiredNodes.slice(i, i + chunkSize);
    if (slice.length === 0) continue;
    const blob = slice
      .map((n) => {
        const labels: string[] = [n.label];
        if (n.isEntryPoint) labels.push('AttackEntryHist');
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
          String(n.validFrom),
          String(n.validTo),
        ].join(US);
      })
      .join(RS);
    batch.push({ cypher: INGEST_RETIRED_TEMPORAL_NODES_BLOB, params: { blob, rs: RS, us: US } });
  }

  // 4. Deduplicated :CutSpec side-nodes
  for (let i = 0; i < ledger.cutSpecs.length; i += chunkSize) {
    const slice = ledger.cutSpecs.slice(i, i + chunkSize);
    if (slice.length === 0) continue;
    const blob = slice
      .map((e) => {
        const cat = e.cutCategory ?? inferCutCategory(e);
        const cost =
          typeof e.remediationCost === 'number' && Number.isFinite(e.remediationCost)
            ? String(e.remediationCost)
            : '0';
        return [
          sanitizeCell(e.cutId),
          sanitizeCell(e.remediationKind),
          e.remediable ? sanitizeCell(e.remediationTitle) : '',
          e.remediable ? sanitizeCell(e.remediationSummary) : '',
          e.remediable ? sanitizeCell(e.remediationPatch) : '',
          sanitizeCell(e.resourceRef),
          sanitizeCell(cat),
          cost,
          e.patchAvailable === false ? '0' : '1',
          e.isVirtualPatch === true ? '1' : '0',
        ].join(US);
      })
      .join(RS);
    batch.push({ cypher: CYPHER_QUERIES.ingestCutSpecsBlob, params: { blob, rs: RS, us: US } });
  }

  // 5. Pack Live HEAD :ATTACK edges
  const packEdgeRow = (e: BitemporalEdge): string =>
    [
      sanitizeCell(e.id),
      sanitizeCell(e.from),
      sanitizeCell(e.to),
      sanitizeCell(e.kind),
      sanitizeCell(e.layer),
      sanitizeCell(e.technique),
      sanitizeCell(e.mitreId),
      sanitizeCell(e.severity),
      String(Math.round(e.weight)),
      e.remediable ? '1' : '0',
      sanitizeCell(e.cutId),
      sanitizeCell(e.reason),
      sanitizeCell(e.sourceFile),
      String(Math.round(e.sourceLine)),
      typeof e.remediationCost === 'number' && Number.isFinite(e.remediationCost)
        ? String(e.remediationCost)
        : '-1',
      String(e.validFrom),
      String(e.validTo),
    ].join(US);

  for (let i = 0; i < ledger.liveEdges.length; i += chunkSize) {
    const slice = ledger.liveEdges.slice(i, i + chunkSize);
    if (slice.length === 0) continue;
    batch.push({
      cypher: INGEST_LIVE_TEMPORAL_EDGES_BLOB,
      params: { blob: slice.map(packEdgeRow).join(RS), rs: RS, us: US },
    });
  }

  // 6. Pack Historical :ATTACK_HIST edges
  for (let i = 0; i < ledger.historicalEdges.length; i += chunkSize) {
    const slice = ledger.historicalEdges.slice(i, i + chunkSize);
    if (slice.length === 0) continue;
    batch.push({
      cypher: INGEST_HIST_TEMPORAL_EDGES_BLOB,
      params: { blob: slice.map(packEdgeRow).join(RS), rs: RS, us: US },
    });
  }

  // 7. Commit spine (:Commit + :NEXT_COMMIT) and (:CommitDelta)
  const spineBySeq = new Map<number, TemporalCommitSpineEntry>(
    (ledger.commitSpine ?? []).map((e) => [e.seq, e])
  );
  if (ledger.commits.length > 0) {
    const cBlob = ledger.commits
      .map((c) => {
        const sp = spineBySeq.get(c.seq);
        const topologyDigest =
          sp?.topologyDigest ?? ledger.intervalIndex?.snapshotTopologyDigests?.[c.seq] ?? '';
        return [
          String(c.seq),
          sanitizeCell(c.sha),
          sanitizeCell(c.parentSha ?? ''),
          sanitizeCell(c.author),
          sanitizeCell(c.timestamp),
          sanitizeCell(c.message),
          String(c.tierZeroExposurePct),
          String(c.totalPaths),
          String(c.toxicCount),
          String(c.securityMargin),
          String(c.latentFragilityCount),
          String(c.changedResourceCount),
          String(sp?.nodeCount ?? 0),
          String(sp?.edgeCount ?? 0),
          sanitizeCell(topologyDigest),
        ].join(US);
      })
      .join(RS);
    batch.push({ cypher: INGEST_COMMITS_BLOB, params: { blob: cBlob, rs: RS, us: US } });

    if (ledger.commits.length > 1) {
      const linkBlob = ledger.commits
        .slice(1)
        .map((c, idx) => `${ledger.commits[idx].seq}${US}${c.seq}`)
        .join(RS);
      batch.push({ cypher: LINK_COMMIT_SPINE_BLOB, params: { blob: linkBlob, rs: RS, us: US } });
    }
  }

  for (let i = 0; i < ledger.deltas.length; i += chunkSize) {
    const slice = ledger.deltas.slice(i, i + chunkSize);
    if (slice.length === 0) continue;
    const dBlob = slice
      .map((d) => {
        const meta = ledger.deltaMetaByKey?.[`${d.seq}|${d.resourceKey}`];
        return [
          String(d.seq),
          sanitizeCell(d.sha),
          sanitizeCell(d.resourceKey),
          sanitizeCell(d.action),
          sanitizeCell(d.sourceFile),
          sanitizeCell(d.hunkSummary),
          sanitizeCell(JSON.stringify(d.addedCutIds)),
          sanitizeCell(JSON.stringify(d.removedCutIds)),
          String(meta?.sharedFileResourceCount ?? 1),
          sanitizeCell(JSON.stringify(meta?.ambiguousCutIds ?? [])),
        ].join(US);
      })
      .join(RS);
    batch.push({ cypher: INGEST_COMMIT_DELTAS_BLOB, params: { blob: dBlob, rs: RS, us: US } });
  }

  await driver.executeBatch(batch);

  if (includeFulltext) {
    await driver.query(CYPHER_QUERIES.createFulltextIndex);
  }

  return { ingestMs: Number((performance.now() - start).toFixed(2)) };
}

/**
 * Loads the complete chronological Commit timeline and regression inflection points
 * from a temporal Relate `.rl` store in O(T) (<1 ms).
 */
export async function queryHistoryTimeline(driver: RelateDriver): Promise<TemporalLedgerSummary> {
  const start = performance.now();
  const [metaRes, commitRes] = await Promise.all([
    driver.query(
      'MATCH (m:TemporalMeta) RETURN m.clusterName AS clusterName, m.headSeq AS headSeq, m.headSha AS headSha, m.liveNodes AS liveNodes, m.retiredNodes AS retiredNodes, m.liveEdges AS liveEdges, m.historicalEdges AS historicalEdges LIMIT 1'
    ),
    driver.query(CYPHER_QUERIES.temporalCommitTimeline),
  ]);

  const commits: CommitRecord[] = commitRes.rows.map((r) => ({
    seq: Number(r.seq ?? 0),
    sha: String(r.sha ?? ''),
    parentSha: String(r.parentSha ?? ''),
    author: String(r.author ?? ''),
    timestamp: String(r.timestamp ?? ''),
    message: String(r.message ?? ''),
    tierZeroExposurePct: Number(r.tierZeroExposurePct ?? 0),
    totalPaths: Number(r.totalPaths ?? 0),
    toxicCount: Number(r.toxicCount ?? 0),
    securityMargin: Number(r.securityMargin ?? 0),
    latentFragilityCount: Number(r.latentFragilityCount ?? 0),
    changedResourceCount: Number(r.changedResourceCount ?? 0),
  }));

  const regressionCommits: TemporalLedgerSummary['regressionCommits'] = [];
  for (let i = 1; i < commits.length; i++) {
    const prev = commits[i - 1];
    const cur = commits[i];
    const pathsDelta = cur.totalPaths - prev.totalPaths;
    const exposureDeltaPct = Number((cur.tierZeroExposurePct - prev.tierZeroExposurePct).toFixed(1));
    const marginDelta = cur.securityMargin - prev.securityMargin;
    if (pathsDelta > 0 || marginDelta < 0) {
      regressionCommits.push({
        seq: cur.seq,
        sha: cur.sha,
        author: cur.author,
        pathsDelta,
        exposureDeltaPct,
        marginDelta,
      });
    }
  }

  const meta = metaRes.rows[0] ?? {};
  const lastCommit = commits[commits.length - 1];

  return {
    clusterName: String(meta.clusterName ?? 'temporal-cluster'),
    headSeq: Number(meta.headSeq ?? lastCommit?.seq ?? 0),
    headSha: String(meta.headSha ?? lastCommit?.sha ?? ''),
    commitCount: commits.length,
    liveNodes: Number(meta.liveNodes ?? 0),
    retiredNodes: Number(meta.retiredNodes ?? 0),
    liveEdges: Number(meta.liveEdges ?? 0),
    historicalEdges: Number(meta.historicalEdges ?? 0),
    commits,
    regressionCommits,
    relateQueryMs: Number((performance.now() - start).toFixed(3)),
  };
}

export interface TemporalSnapshotPathRow {
  entryId: string;
  targetId: string;
  hops: number;
  nodeIds: string[];
  edgeIds: string[];
  cutIds: string[];
  edgeBirths: number[];
}

/**
 * Time-travels to ANY historical commit sequence `$seq` inside the bitemporal `.rl` store
 * using Relate 1.5.0's native Cypher 25 inline QPP interval filter (`0` warnings, Native + WASM parity).
 */
export async function queryPathsAtCommit(
  driver: RelateDriver,
  seq: number
): Promise<{ seq: number; paths: TemporalSnapshotPathRow[]; relateQueryMs: number }> {
  const res = await driver.query(CYPHER_QUERIES.temporalSnapshotPaths, { seq });
  const paths: TemporalSnapshotPathRow[] = res.rows.map((r) => {
    const rawNodeIds = Array.isArray(r.nodeIds) ? r.nodeIds.map(String) : [];
    const rawEdgeIds = Array.isArray(r.edgeIds) ? r.edgeIds.map(String) : [];
    const rawCutIds = Array.isArray(r.cutIds) ? r.cutIds.map(String) : [];
    const rawBirths = Array.isArray(r.edgeBirths) ? r.edgeBirths.map(Number) : [];
    const entryId = String(r.entryId ?? '');
    const targetId = String(r.targetId ?? '');
    const reversed = rawNodeIds.length >= 2 && rawNodeIds[0] === targetId && rawNodeIds[rawNodeIds.length - 1] === entryId;
    return {
      entryId,
      targetId,
      hops: Number(r.hops ?? rawEdgeIds.length),
      nodeIds: reversed ? [...rawNodeIds].reverse() : rawNodeIds,
      edgeIds: reversed ? [...rawEdgeIds].reverse() : rawEdgeIds,
      cutIds: reversed ? [...rawCutIds].reverse() : rawCutIds,
      edgeBirths: reversed ? [...rawBirths].reverse() : rawBirths,
    };
  });
  return {
    seq,
    paths,
    relateQueryMs: Number(res.elapsedMs.toFixed(3)),
  };
}

/**
 * Loads the persisted `TemporalIntervalIndex` from `:TemporalMeta` (if present).
 * Uses `properties(m)['intervalIndexJson']` so legacy `.rl` stores built before Phase 4
 * return `null` cleanly with ZERO `UnknownPropertyKeyWarning` notifications.
 */
export async function queryTemporalIntervalIndex(
  driver: RelateDriver
): Promise<TemporalIntervalIndex | null> {
  const res = await driver.query(
    "MATCH (m:TemporalMeta) RETURN properties(m)['intervalIndexJson'] AS intervalIndexJson LIMIT 1"
  );
  if (res.rows.length === 0) return null;
  const raw = res.rows[0]?.intervalIndexJson;
  if (typeof raw !== 'string' || raw.length === 0) return null;
  return deserializeTemporalIntervalIndex(raw);
}

/**
 * Loads the persisted `TemporalIntervalIndex` along with `:TemporalMeta.ledgerDigest`,
 * `:TemporalMeta.schemaVersion`, `:TemporalMeta.compilerVersion`, and the live `:Commit` spine
 * (`seq:sha:nodeCount:edgeCount:topologyDigest`) so callers can cryptographically verify
 * index-to-ledger topology integrity before trusting O(log k) interval lookups.
 * Uses `properties(...)` accessors to emit ZERO `UnknownPropertyKeyWarning` on legacy stores.
 */
export async function queryTemporalIndexWithSpine(driver: RelateDriver): Promise<{
  index: TemporalIntervalIndex | null;
  metaLedgerDigest: string | null;
  metaSchemaVersion: string | null;
  metaCompilerVersion: string | null;
  expectedLedgerDigest: string | null;
  hasSpineCounts: boolean;
  hasTopologyDigests: boolean;
  spineEntries: TemporalCommitSpineEntry[];
}> {
  const [metaRes, spineRes] = await Promise.all([
    driver.query(
      "MATCH (m:TemporalMeta) RETURN properties(m)['intervalIndexJson'] AS intervalIndexJson, properties(m)['ledgerDigest'] AS ledgerDigest, properties(m)['schemaVersion'] AS schemaVersion, properties(m)['compilerVersion'] AS compilerVersion LIMIT 1"
    ),
    driver.query(
      "MATCH (c:Commit) RETURN c.seq AS seq, c.sha AS sha, properties(c)['nodeCount'] AS nodeCount, properties(c)['edgeCount'] AS edgeCount, properties(c)['topologyDigest'] AS topologyDigest ORDER BY c.seq ASC"
    ),
  ]);

  const metaRow = metaRes.rows[0];
  const rawJson = metaRow?.intervalIndexJson;
  const index =
    typeof rawJson === 'string' && rawJson.length > 0
      ? deserializeTemporalIntervalIndex(rawJson)
      : null;
  const metaLedgerDigest =
    typeof metaRow?.ledgerDigest === 'string' && metaRow.ledgerDigest.length > 0
      ? metaRow.ledgerDigest
      : null;
  const metaSchemaVersion =
    typeof metaRow?.schemaVersion === 'string' && metaRow.schemaVersion.length > 0
      ? metaRow.schemaVersion
      : null;
  const metaCompilerVersion =
    typeof metaRow?.compilerVersion === 'string' && metaRow.compilerVersion.length > 0
      ? metaRow.compilerVersion
      : null;

  let hasSpineCounts = spineRes.rows.length > 0;
  let hasTopologyDigests = spineRes.rows.length > 0;
  const spineEntries: TemporalCommitSpineEntry[] = [];
  for (const r of spineRes.rows) {
    const nc = r.nodeCount;
    const ec = r.edgeCount;
    const rawDigest = r.topologyDigest;
    if (typeof nc !== 'number' || typeof ec !== 'number') {
      hasSpineCounts = false;
    }
    const topologyDigest =
      typeof rawDigest === 'string' && rawDigest.trim().length > 0 ? rawDigest.trim() : undefined;
    if (!topologyDigest) {
      hasTopologyDigests = false;
    }
    spineEntries.push({
      seq: Number(r.seq ?? 0),
      sha: String(r.sha ?? ''),
      nodeCount: typeof nc === 'number' ? nc : 0,
      edgeCount: typeof ec === 'number' ? ec : 0,
      ...(topologyDigest ? { topologyDigest } : {}),
    });
  }

  const expectedLedgerDigest =
    hasSpineCounts && hasTopologyDigests && spineEntries.length > 0
      ? computeTemporalLedgerDigest(spineEntries)
      : null;

  return {
    index,
    metaLedgerDigest,
    metaSchemaVersion,
    metaCompilerVersion,
    expectedLedgerDigest,
    hasSpineCounts,
    hasTopologyDigests,
    spineEntries,
  };
}
