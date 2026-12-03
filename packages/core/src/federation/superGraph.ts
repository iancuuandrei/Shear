import type {
  AssetLabel,
  CompiledGraph,
  FederatedAttackPath,
  FederatedChokePoint,
  FederationReport,
  GraphEdge,
  GraphNode,
  PortalSummaryEdge,
  RelateDriver,
  ShardPortalSummary,
} from '../model/types.js';
import { TECHNIQUES } from '../model/techniques.js';
import { CYPHER_QUERIES } from '../cypher/queries.js';
import { isEdgeRemediable, type MinCutBoundKind } from './portalExtractor.js';

const FED_META_PREFIX = '__fed__:';

const VALID_MIN_CUT_BOUNDS = new Set<MinCutBoundKind>([
  'exact',
  'upper-bound',
  'infeasible',
  'incomplete',
]);

function parseMinCutBound(raw: unknown): MinCutBoundKind | undefined {
  return typeof raw === 'string' && VALID_MIN_CUT_BOUNDS.has(raw as MinCutBoundKind)
    ? (raw as MinCutBoundKind)
    : undefined;
}

const CHECK_SHARD_PAIR_QUERY = `
MATCH (a:Asset {id: $fromId})
MATCH (b:Asset {id: $toId})
MATCH p = ANY SHORTEST (a)-[:ATTACK]->+(b)
RETURN length(p) AS hops
LIMIT 1`.trim();

interface SuperEdgeMeta {
  edgeId: string;
  shardId: string;
  kind: PortalSummaryEdge['kind'];
  fromId: string;
  toId: string;
  localFromId: string;
  localToId: string;
  hopWeight: number;
  witnessEdgeIds: string[];
  pathCutIds: string[];
  exactSingleCutIds: string[];
  minCutCost: number;
  minCutBound?: MinCutBoundKind;
  isGlobal: boolean;
  shardEffectiveNodes?: number;
  shardEffectiveEdges?: number;
}

interface FederationGraphIndex {
  shardCount: number;
  totalEffectiveAssets: number;
  totalEffectiveEdges: number;
  shardIds: string[];
  edgeMeta: Map<string, SuperEdgeMeta>;
  edgesByCutId: Map<string, SuperEdgeMeta[]>;
  baseRevAdj: Map<string, SuperEdgeMeta[]>;
  tierZeros: GraphNode[];
  entryById: Map<string, GraphNode>;
  portalIds: Set<string>;
  targetShardMap: Map<string, string>;
}

function buildFastLookups(
  nodes: GraphNode[],
  edgeMeta: Map<string, SuperEdgeMeta>
): {
  edgesByCutId: Map<string, SuperEdgeMeta[]>;
  baseRevAdj: Map<string, SuperEdgeMeta[]>;
  tierZeros: GraphNode[];
  entryById: Map<string, GraphNode>;
} {
  const edgesByCutId = new Map<string, SuperEdgeMeta[]>();
  const baseRevAdj = new Map<string, SuperEdgeMeta[]>();

  for (const meta of edgeMeta.values()) {
    let revList = baseRevAdj.get(meta.toId);
    if (!revList) {
      revList = [];
      baseRevAdj.set(meta.toId, revList);
    }
    revList.push(meta);

    for (const cid of meta.pathCutIds) {
      if (!cid) continue;
      let cutList = edgesByCutId.get(cid);
      if (!cutList) {
        cutList = [];
        edgesByCutId.set(cid, cutList);
      }
      cutList.push(meta);
    }
  }

  const tierZeros: GraphNode[] = [];
  const entryById = new Map<string, GraphNode>();
  for (const n of nodes) {
    if (n.tierZero) tierZeros.push(n);
    if (n.isEntryPoint) entryById.set(n.id, n);
  }
  return { edgesByCutId, baseRevAdj, tierZeros, entryById };
}

const FEDERATION_INDEX_CACHE = new WeakMap<CompiledGraph, FederationGraphIndex>();

export interface AnalyzeFederationOptions {
  /**
   * Optional map of `shardId -> RelateDriver` for lazy shard-local MVCC re-verification
   * whenever a candidate cut hits a shard-internal super-edge with `cutId ∉ exactSingleCutIds`
   * (Resolution C10b).
   */
  shardDrivers?: Map<string, RelateDriver>;
  /**
   * Optional map of `shardId -> CompiledGraph` for exact in-memory fallback re-verification
   * when `shardDrivers` is not provided.
   */
  shardGraphs?: Map<string, CompiledGraph>;
  /** Optional cutIds already applied globally or on specific shards. */
  cutIds?: string[];
  /** Maximum super-hops allowed in cross-cluster paths (default: 12). */
  maxSuperHops?: number;
  /** Maximum choke points to return (default: 20). */
  maxChokeCandidates?: number;
  /** Include paths staying wholly inside a single shard (default: false — cross-cluster/global only). */
  includeIntraShardPaths?: boolean;
}

function isGlobalEntryId(id: string): boolean {
  return (
    id === 'entry:internet' ||
    id === 'entry:github-fork-pr' ||
    id.startsWith('entry:github-') ||
    id.startsWith('entry:third-party-action:')
  );
}

function isGlobalTargetId(id: string): boolean {
  return id.startsWith('tz:org:') || id.startsWith('tz:data:');
}

function scopeEntryId(shardId: string, entryId: string): string {
  if (isGlobalEntryId(entryId)) return entryId;
  const prefix = `shard:${shardId}:`;
  return entryId.startsWith(prefix) ? entryId : `${prefix}${entryId}`;
}

function scopeTierZeroId(shardId: string, tzId: string): { scopedId: string; isGlobal: boolean; localName: string } {
  if (isGlobalTargetId(tzId)) {
    return { scopedId: tzId, isGlobal: true, localName: tzId.replace(/^tz:/, '') };
  }
  const alreadyPrefix = `tz:${shardId}:`;
  if (tzId.startsWith(alreadyPrefix)) {
    return { scopedId: tzId, isGlobal: false, localName: tzId.slice(alreadyPrefix.length) };
  }
  const localName = tzId.startsWith('tz:') ? tzId.slice(3) : tzId;
  return { scopedId: `tz:${shardId}:${localName}`, isGlobal: false, localName };
}

function inferLabelFromId(id: string): { label: AssetLabel; kind: string; isPortal: boolean; tierZero: boolean; isEntryPoint: boolean } {
  if (id.startsWith('tz:')) {
    return { label: 'CrownJewel', kind: 'TierZeroTarget', isPortal: false, tierZero: true, isEntryPoint: false };
  }
  if (id === 'entry:internet' || id.startsWith('entry:')) {
    return { label: 'EntryPoint', kind: 'EntryPoint', isPortal: false, tierZero: false, isEntryPoint: true };
  }
  if (id.startsWith('cloud:')) {
    return { label: 'CloudRole', kind: 'CloudIAMRole', isPortal: true, tierZero: false, isEntryPoint: false };
  }
  if (id.startsWith('reg:')) {
    return { label: 'RegistryImage', kind: 'RegistryImage', isPortal: true, tierZero: false, isEntryPoint: false };
  }
  if (id.startsWith('gitrepo:')) {
    return { label: 'CodeRepo', kind: 'CodeRepo', isPortal: true, tierZero: false, isEntryPoint: false };
  }
  if (id.startsWith('data:')) {
    return { label: 'DataAsset', kind: 'DataAsset', isPortal: true, tierZero: false, isEntryPoint: false };
  }
  return { label: 'ClusterPortal', kind: 'ClusterPortal', isPortal: true, tierZero: false, isEntryPoint: false };
}

function serializeEdgeMeta(meta: SuperEdgeMeta): string {
  return (
    FED_META_PREFIX +
    JSON.stringify({
      s: meta.shardId,
      k: meta.kind,
      lf: meta.localFromId,
      lt: meta.localToId,
      h: meta.hopWeight,
      w: meta.witnessEdgeIds,
      p: meta.pathCutIds,
      e: meta.exactSingleCutIds,
      c: Number.isFinite(meta.minCutCost) ? meta.minCutCost : -1,
      ...(meta.minCutBound ? { b: meta.minCutBound } : {}),
      g: meta.isGlobal ? 1 : 0,
      ...(meta.shardEffectiveNodes !== undefined ? { en: meta.shardEffectiveNodes } : {}),
      ...(meta.shardEffectiveEdges !== undefined ? { ee: meta.shardEffectiveEdges } : {}),
    })
  );
}

function parseEdgeMetaFallback(edge: GraphEdge): SuperEdgeMeta {
  if (edge.remediationSummary.startsWith(FED_META_PREFIX)) {
    try {
      const parsed = JSON.parse(edge.remediationSummary.slice(FED_META_PREFIX.length)) as {
        s?: string;
        k?: PortalSummaryEdge['kind'];
        lf?: string;
        lt?: string;
        h?: number;
        w?: string[];
        p?: string[];
        e?: string[];
        c?: number;
        b?: string;
        g?: number;
        en?: number;
        ee?: number;
      };
      const minCutCost =
        typeof parsed.c === 'number' && parsed.c >= 0
          ? parsed.c
          : typeof edge.remediationCost === 'number' && Number.isFinite(edge.remediationCost)
            ? edge.remediationCost
            : Number.POSITIVE_INFINITY;
      return {
        edgeId: edge.id,
        shardId: parsed.s ?? (edge.resourceRef || 'global'),
        kind: parsed.k ?? (edge.kind as PortalSummaryEdge['kind']),
        fromId: edge.from,
        toId: edge.to,
        localFromId: parsed.lf ?? edge.from,
        localToId: parsed.lt ?? edge.to,
        hopWeight: Math.max(1, Number(parsed.h ?? edge.weight ?? 1)),
        witnessEdgeIds: Array.isArray(parsed.w) ? parsed.w : [],
        pathCutIds: Array.isArray(parsed.p)
          ? parsed.p
          : isEdgeRemediable(edge) && edge.cutId
            ? [edge.cutId]
            : [],
        exactSingleCutIds: Array.isArray(parsed.e) ? parsed.e : [],
        minCutCost,
        ...(parseMinCutBound(parsed.b) ? { minCutBound: parseMinCutBound(parsed.b) } : {}),
        isGlobal: parsed.g === 1 || edge.kind === 'GLOBAL_TRUST',
        shardEffectiveNodes: typeof parsed.en === 'number' ? parsed.en : undefined,
        shardEffectiveEdges: typeof parsed.ee === 'number' ? parsed.ee : undefined,
      };
    } catch {
      // fall through to generic reconstruction
    }
  }

  const isGlobal = edge.kind === 'GLOBAL_TRUST';
  const remediable = isEdgeRemediable(edge);
  return {
    edgeId: edge.id,
    shardId: isGlobal ? 'global' : edge.resourceRef.replace(/^shard:/, '') || 'global',
    kind: (['PORTAL_OUT', 'PORTAL_IN', 'PORTAL_BRIDGE', 'GLOBAL_TRUST'].includes(edge.kind)
      ? edge.kind
      : 'GLOBAL_TRUST') as PortalSummaryEdge['kind'],
    fromId: edge.from,
    toId: edge.to,
    localFromId: edge.from,
    localToId: edge.to,
    hopWeight: Math.max(1, Math.round(edge.weight || 1)),
    witnessEdgeIds: [],
    pathCutIds: remediable && edge.cutId ? [edge.cutId] : [],
    exactSingleCutIds: isGlobal && remediable && edge.cutId ? [edge.cutId] : [],
    minCutCost:
      !remediable
        ? Number.POSITIVE_INFINITY
        : typeof edge.remediationCost === 'number' && Number.isFinite(edge.remediationCost)
          ? edge.remediationCost
          : 4.0,
    minCutBound: remediable ? 'exact' : 'infeasible',
    isGlobal,
  };
}

function resolveFederationIndex(superGraph: CompiledGraph): FederationGraphIndex {
  const cached = FEDERATION_INDEX_CACHE.get(superGraph);
  if (cached) return cached;

  const edgeMeta = new Map<string, SuperEdgeMeta>();
  const shardSet = new Set<string>();
  const portalIds = new Set<string>();
  const targetShardMap = new Map<string, string>();
  const shardEffectiveTotals = new Map<string, { nodes: number; edges: number }>();

  for (const n of superGraph.nodes) {
    if (n.isPortal || n.metadata?.isPortal === true) {
      portalIds.add(n.id);
    }
    const sid = typeof n.metadata?.shardId === 'string' ? n.metadata.shardId : '';
    if (sid && sid !== 'global') {
      shardSet.add(sid);
      if (typeof n.metadata?.shardEffectiveNodes === 'number') {
        shardEffectiveTotals.set(sid, {
          nodes: Number(n.metadata.shardEffectiveNodes),
          edges: Number(n.metadata.shardEffectiveEdges ?? 0),
        });
      }
    }
    if (n.tierZero) {
      targetShardMap.set(
        n.id,
        n.metadata?.isGlobalTarget === true || !sid ? 'global' : sid
      );
    }
  }

  for (const e of superGraph.edges) {
    const meta = parseEdgeMetaFallback(e);
    edgeMeta.set(e.id, meta);
    if (meta.shardId && meta.shardId !== 'global') {
      shardSet.add(meta.shardId);
      if (meta.shardEffectiveNodes !== undefined && !shardEffectiveTotals.has(meta.shardId)) {
        shardEffectiveTotals.set(meta.shardId, {
          nodes: meta.shardEffectiveNodes,
          edges: meta.shardEffectiveEdges ?? 0,
        });
      }
    }
  }

  let totalEffectiveAssets = 0;
  let totalEffectiveEdges = 0;
  if (shardEffectiveTotals.size > 0) {
    for (const t of shardEffectiveTotals.values()) {
      totalEffectiveAssets += t.nodes;
      totalEffectiveEdges += t.edges;
    }
  } else {
    totalEffectiveAssets = superGraph.nodes.length;
    totalEffectiveEdges = superGraph.edges.length;
  }

  const lookups = buildFastLookups(superGraph.nodes, edgeMeta);
  const rebuilt: FederationGraphIndex = {
    shardCount: shardSet.size,
    totalEffectiveAssets,
    totalEffectiveEdges,
    shardIds: [...shardSet].sort(),
    edgeMeta,
    ...lookups,
    portalIds,
    targetShardMap,
  };
  FEDERATION_INDEX_CACHE.set(superGraph, rebuilt);
  return rebuilt;
}

/**
 * Merges N compressed `ShardPortalSummary` snapshots and optional cross-account/cross-cluster
 * `GLOBAL_TRUST` edges into a single compact `CompiledGraph` ready for Relate ingestion
 * (`federation.rl`) and sub-millisecond cross-cluster analysis.
 */
export function buildFederatedSuperGraph(
  shards: ShardPortalSummary[],
  globalEdges: GraphEdge[] = []
): CompiledGraph {
  const t0 = performance.now();
  const nodeMap = new Map<string, GraphNode>();
  const edgeMap = new Map<string, GraphEdge>();
  const edgeMeta = new Map<string, SuperEdgeMeta>();
  const portalIds = new Set<string>();
  const targetShardMap = new Map<string, string>();
  const shardIds: string[] = [];

  let totalEffectiveAssets = 0;
  let totalEffectiveEdges = 0;

  const ensureNode = (node: GraphNode): GraphNode => {
    const existing = nodeMap.get(node.id);
    if (existing) {
      existing.tierZero = existing.tierZero || node.tierZero;
      existing.isEntryPoint = existing.isEntryPoint || node.isEntryPoint;
      existing.internetExposed = existing.internetExposed || node.internetExposed;
      existing.isPortal = existing.isPortal || node.isPortal ? true : undefined;
      existing.riskScore = Math.max(existing.riskScore, node.riskScore);
      existing.metadata = { ...existing.metadata, ...node.metadata };
      return existing;
    }
    nodeMap.set(node.id, node);
    return node;
  };

  for (const shard of shards) {
    shardIds.push(shard.shardId);
    totalEffectiveAssets += shard.effectiveNodes;
    totalEffectiveEdges += shard.effectiveEdges;

    const shardStatsMeta = {
      shardId: shard.shardId,
      shardEffectiveNodes: shard.effectiveNodes,
      shardEffectiveEdges: shard.effectiveEdges,
    };

    // 1. Canonical shared portals (unprefixed -> automatically merge across clusters!)
    for (const p of shard.portals) {
      portalIds.add(p.id);
      ensureNode({
        id: p.id,
        label: p.label,
        kind: p.kind,
        name: p.name,
        namespace: 'federation',
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        isPortal: true,
        riskScore: 70,
        summary: `Federated ${p.portalKind} boundary portal ${p.name}`,
        sourceFile: shard.storePath,
        sourceLine: 0,
        metadata: {
          isPortal: true,
          portalKind: p.portalKind,
        },
      });
    }

    // 2. Scoped entries (entry:internet remains global; cluster-local footholds scoped per shard)
    for (const entry of shard.entries) {
      const scopedId = scopeEntryId(shard.shardId, entry.id);
      const isGlobal = isGlobalEntryId(entry.id);
      ensureNode({
        id: scopedId,
        label: isGlobal ? 'EntryPoint' : 'Workload',
        kind: isGlobal ? 'EntryPoint' : 'ShardEntry',
        name: isGlobal ? entry.id.replace(/^entry:/, '') : `${shard.shardId}/${entry.id}`,
        namespace: isGlobal ? 'global' : shard.shardId,
        tierZero: false,
        isEntryPoint: true,
        internetExposed: entry.internetExposed || entry.id === 'entry:internet',
        riskScore: entry.internetExposed ? 80 : 40,
        summary: isGlobal
          ? `Global external entry ${entry.id}`
          : `Entry ${entry.id} in shard ${shard.shardId} (ns: ${entry.namespace})`,
        sourceFile: shard.storePath,
        sourceLine: 0,
        metadata: isGlobal
          ? { isGlobalEntry: true }
          : { ...shardStatsMeta, localEntryId: entry.id, localNamespace: entry.namespace },
      });
    }

    // 3. Scoped Tier-Zero sinks (local sinks prefixed `tz:<shardId>:<name>`, global sinks kept verbatim)
    for (const tz of shard.tierZeros) {
      const { scopedId, isGlobal, localName } = scopeTierZeroId(shard.shardId, tz.id);
      targetShardMap.set(scopedId, isGlobal ? 'global' : shard.shardId);
      ensureNode({
        id: scopedId,
        label: 'CrownJewel',
        kind: 'TierZeroTarget',
        name: isGlobal ? tz.name : `${shard.shardId}/${localName}`,
        namespace: isGlobal ? 'global' : shard.shardId,
        tierZero: true,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 100,
        summary: isGlobal
          ? `Global Tier Zero target ${tz.name}`
          : `Cluster Tier Zero target ${localName} in shard ${shard.shardId}`,
        sourceFile: shard.storePath,
        sourceLine: 0,
        metadata: isGlobal
          ? { isGlobalTarget: true, shardId: 'global', localTargetId: tz.id }
          : { ...shardStatsMeta, isGlobalTarget: false, localTargetId: tz.id },
      });
    }

    // 4. Compressed Portal Summary Edges (PORTAL_OUT, PORTAL_IN, PORTAL_BRIDGE)
    for (const se of shard.summaryEdges) {
      let fromId = se.fromId;
      let toId = se.toId;

      if (se.kind === 'PORTAL_OUT') {
        fromId = scopeEntryId(shard.shardId, se.fromId);
        if (!nodeMap.has(fromId)) {
          const isGlobal = isGlobalEntryId(se.fromId);
          ensureNode({
            id: fromId,
            label: isGlobal ? 'EntryPoint' : 'Workload',
            kind: isGlobal ? 'EntryPoint' : 'ShardEntry',
            name: isGlobal ? se.fromId.replace(/^entry:/, '') : `${shard.shardId}/${se.fromId}`,
            namespace: isGlobal ? 'global' : shard.shardId,
            tierZero: false,
            isEntryPoint: true,
            internetExposed: se.fromId === 'entry:internet',
            riskScore: 50,
            summary: `Entry ${se.fromId} in shard ${shard.shardId}`,
            sourceFile: shard.storePath,
            sourceLine: 0,
            metadata: isGlobal ? { isGlobalEntry: true } : { ...shardStatsMeta, localEntryId: se.fromId },
          });
        }
        portalIds.add(toId);
        if (!nodeMap.has(toId)) {
          const inferred = inferLabelFromId(toId);
          ensureNode({
            id: toId,
            label: inferred.label,
            kind: inferred.kind,
            name: toId,
            namespace: 'federation',
            tierZero: false,
            isEntryPoint: false,
            internetExposed: false,
            isPortal: true,
            riskScore: 70,
            summary: `Portal ${toId}`,
            sourceFile: shard.storePath,
            sourceLine: 0,
            metadata: { isPortal: true },
          });
        }
      } else if (se.kind === 'PORTAL_IN') {
        portalIds.add(fromId);
        const scopedTz = scopeTierZeroId(shard.shardId, se.toId);
        toId = scopedTz.scopedId;
        targetShardMap.set(toId, scopedTz.isGlobal ? 'global' : shard.shardId);
        if (!nodeMap.has(fromId)) {
          const inferred = inferLabelFromId(fromId);
          ensureNode({
            id: fromId,
            label: inferred.label,
            kind: inferred.kind,
            name: fromId,
            namespace: 'federation',
            tierZero: false,
            isEntryPoint: false,
            internetExposed: false,
            isPortal: true,
            riskScore: 70,
            summary: `Portal ${fromId}`,
            sourceFile: shard.storePath,
            sourceLine: 0,
            metadata: { isPortal: true },
          });
        }
        if (!nodeMap.has(toId)) {
          ensureNode({
            id: toId,
            label: 'CrownJewel',
            kind: 'TierZeroTarget',
            name: scopedTz.isGlobal ? scopedTz.localName : `${shard.shardId}/${scopedTz.localName}`,
            namespace: scopedTz.isGlobal ? 'global' : shard.shardId,
            tierZero: true,
            isEntryPoint: false,
            internetExposed: false,
            riskScore: 100,
            summary: `Tier Zero target ${toId}`,
            sourceFile: shard.storePath,
            sourceLine: 0,
            metadata: scopedTz.isGlobal
              ? { isGlobalTarget: true, shardId: 'global', localTargetId: se.toId }
              : { ...shardStatsMeta, isGlobalTarget: false, localTargetId: se.toId },
          });
        }
      } else if (se.kind === 'PORTAL_BRIDGE') {
        portalIds.add(fromId);
        portalIds.add(toId);
        for (const pid of [fromId, toId]) {
          if (!nodeMap.has(pid)) {
            const inferred = inferLabelFromId(pid);
            ensureNode({
              id: pid,
              label: inferred.label,
              kind: inferred.kind,
              name: pid,
              namespace: 'federation',
              tierZero: false,
              isEntryPoint: false,
              internetExposed: false,
              isPortal: true,
              riskScore: 70,
              summary: `Portal ${pid}`,
              sourceFile: shard.storePath,
              sourceLine: 0,
              metadata: { isPortal: true },
            });
          }
        }
      }

      if (fromId === toId) continue;

      const edgeId = `fed:${shard.shardId}:${se.id}`;
      const tech = TECHNIQUES[se.kind];
      const hopWeight = Math.max(1, Math.round(se.hopWeight));
      const meta: SuperEdgeMeta = {
        edgeId,
        shardId: shard.shardId,
        kind: se.kind,
        fromId,
        toId,
        localFromId: se.fromId,
        localToId: se.toId,
        hopWeight,
        witnessEdgeIds: [...se.witnessEdgeIds],
        pathCutIds: [...se.pathCutIds],
        exactSingleCutIds: [...se.exactSingleCutIds],
        minCutCost: se.minCutCost,
        ...(se.minCutBound ? { minCutBound: se.minCutBound } : {}),
        isGlobal: false,
        shardEffectiveNodes: shard.effectiveNodes,
        shardEffectiveEdges: shard.effectiveEdges,
      };
      edgeMeta.set(edgeId, meta);

      const primaryCutId = se.exactSingleCutIds[0] ?? se.pathCutIds[0] ?? `shard-edge:${shard.shardId}:${se.id}`;
      edgeMap.set(edgeId, {
        id: edgeId,
        from: fromId,
        to: toId,
        kind: se.kind,
        layer: 'federation',
        technique: tech.technique,
        mitreId: tech.mitreId,
        severity: tech.severity,
        weight: hopWeight,
        remediable: se.pathCutIds.length > 0 && Number.isFinite(se.minCutCost) && se.minCutBound !== 'infeasible',
        cutId: primaryCutId,
        remediationKind: 'narrow-role-rule',
        remediationTitle: `Break shard ${shard.shardId} portal transit (${se.fromId} -> ${se.toId})`,
        remediationSummary: serializeEdgeMeta(meta),
        remediationPatch: `# Remediate cutId "${primaryCutId}" inside shard ${shard.shardId} (${shard.storePath})`,
        reason: `Shard ${shard.shardId} compressed ${hopWeight}-hop ${se.kind} path (${se.fromId} -> ${se.toId})`,
        sourceFile: shard.storePath,
        sourceLine: 0,
        resourceRef: `shard:${shard.shardId}`,
        remediationCost: Number.isFinite(se.minCutCost) ? se.minCutCost : undefined,
      });
    }
  }

  // 5. Attach Cross-Account / Cross-Cluster GLOBAL_TRUST edges
  const knownShardSet = new Set(shardIds);
  let globalSeq = 0;
  for (const ge of globalEdges) {
    if (ge.from === ge.to) continue;

    for (const endpointId of [ge.from, ge.to]) {
      if (!nodeMap.has(endpointId)) {
        const inf = inferLabelFromId(endpointId);
        if (inf.isPortal) portalIds.add(endpointId);
        let inferredShard = 'global';
        if (inf.tierZero) {
          const m = /^tz:([^:]+):/.exec(endpointId);
          if (m && knownShardSet.has(m[1])) {
            inferredShard = m[1];
          }
          targetShardMap.set(endpointId, inferredShard);
        }
        ensureNode({
          id: endpointId,
          label: inf.label,
          kind: inf.kind,
          name: endpointId.replace(/^(?:tz|cloud|reg|gitrepo|data|portal|entry):/, ''),
          namespace: inferredShard,
          tierZero: inf.tierZero,
          isEntryPoint: inf.isEntryPoint,
          internetExposed: endpointId === 'entry:internet',
          isPortal: inf.isPortal ? true : undefined,
          riskScore: inf.tierZero ? 100 : 75,
          summary: `Global federated asset ${endpointId}`,
          sourceFile: ge.sourceFile || 'global-trust',
          sourceLine: ge.sourceLine || 0,
          metadata: {
            isPortal: inf.isPortal,
            isGlobalTarget: inf.tierZero && inferredShard === 'global',
            shardId: inferredShard,
          },
        });
      }
    }

    const edgeId = ge.id && !edgeMap.has(ge.id) ? ge.id : `fed:global:${++globalSeq}`;
    const tech = TECHNIQUES.GLOBAL_TRUST;
    const hopWeight = Math.max(1, Math.round(ge.weight || 1));
    const cutId = ge.cutId || `global-trust:${ge.from}=>${ge.to}`;
    const remediable = isEdgeRemediable(ge);
    const minCutCost =
      !remediable
        ? Number.POSITIVE_INFINITY
        : typeof ge.remediationCost === 'number' && Number.isFinite(ge.remediationCost) && ge.remediationCost > 0
          ? ge.remediationCost
          : 4.0;

    const meta: SuperEdgeMeta = {
      edgeId,
      shardId: 'global',
      kind: 'GLOBAL_TRUST',
      fromId: ge.from,
      toId: ge.to,
      localFromId: ge.from,
      localToId: ge.to,
      hopWeight,
      witnessEdgeIds: [edgeId],
      pathCutIds: remediable ? [cutId] : [],
      exactSingleCutIds: remediable ? [cutId] : [],
      minCutCost,
      minCutBound: remediable ? 'exact' : 'infeasible',
      isGlobal: true,
    };
    edgeMeta.set(edgeId, meta);

    edgeMap.set(edgeId, {
      ...ge,
      id: edgeId,
      kind: 'GLOBAL_TRUST',
      layer: 'federation',
      technique: ge.technique || tech.technique,
      mitreId: ge.mitreId || tech.mitreId,
      severity: ge.severity || tech.severity,
      weight: hopWeight,
      remediable,
      cutId,
      remediationKind: ge.remediationKind && ge.remediationKind !== 'none' ? ge.remediationKind : 'least-privilege-cloud-iam',
      remediationTitle: ge.remediationTitle || `Revoke cross-account trust (${ge.from} -> ${ge.to})`,
      remediationSummary: serializeEdgeMeta(meta),
      remediationPatch: ge.remediationPatch || `# Restrict trust policy on ${ge.to}`,
      reason: ge.reason || `Cross-account/cross-cluster trust link from ${ge.from} to ${ge.to}`,
      resourceRef: 'global',
      remediationCost: Number.isFinite(minCutCost) ? minCutCost : undefined,
    });
  }

  const nodes = [...nodeMap.values()];
  const edges = [...edgeMap.values()];
  const compileMs = Number((performance.now() - t0).toFixed(3));

  const compiled: CompiledGraph = {
    name: `federation (${shards.length} shards)`,
    nodes,
    edges,
    stats: {
      resourcesParsed: totalEffectiveAssets,
      namespaces: shards.length,
      workloads: nodes.filter((n) => n.label === 'Workload').length,
      principals: nodes.filter((n) => n.label === 'Principal').length,
      roles: nodes.filter((n) => n.label === 'Role').length,
      secrets: nodes.filter((n) => n.label === 'Secret').length,
      cloudRoles: nodes.filter((n) => n.label === 'CloudRole').length,
      tierZeroCount: nodes.filter((n) => n.tierZero).length,
      internetExposedCount: nodes.filter((n) => n.internetExposed).length,
      parseMs: 0,
      compileMs,
    },
    warnings: [],
  };

  const lookups = buildFastLookups(nodes, edgeMeta);
  FEDERATION_INDEX_CACHE.set(compiled, {
    shardCount: shards.length,
    totalEffectiveAssets,
    totalEffectiveEdges,
    shardIds: [...new Set(shardIds)].sort(),
    edgeMeta,
    ...lookups,
    portalIds,
    targetShardMap,
  });

  return compiled;
}

// --- Compact Binary Min-Heap for Exact Reverse Multi-Source Dijkstra ---

interface HeapItem {
  labelId: number;
  stateKey: string;
  nodeId: string;
  crossed: 0 | 1;
  effHops: number;
  superHops: number;
}

class DijkstraMinHeap {
  private data: HeapItem[] = [];

  get size(): number {
    return this.data.length;
  }

  private less(a: HeapItem, b: HeapItem): boolean {
    if (a.effHops !== b.effHops) return a.effHops < b.effHops;
    if (a.superHops !== b.superHops) return a.superHops < b.superHops;
    if (a.stateKey !== b.stateKey) return a.stateKey < b.stateKey;
    return a.labelId < b.labelId;
  }

  push(item: HeapItem): void {
    this.data.push(item);
    let i = this.data.length - 1;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (!this.less(this.data[i], this.data[parent])) break;
      const tmp = this.data[parent];
      this.data[parent] = this.data[i];
      this.data[i] = tmp;
      i = parent;
    }
  }

  pop(): HeapItem | undefined {
    if (this.data.length === 0) return undefined;
    const top = this.data[0];
    const last = this.data.pop()!;
    if (this.data.length > 0) {
      this.data[0] = last;
      let i = 0;
      const n = this.data.length;
      while (true) {
        const l = (i << 1) + 1;
        const r = l + 1;
        let smallest = i;
        if (l < n && this.less(this.data[l], this.data[smallest])) smallest = l;
        if (r < n && this.less(this.data[r], this.data[smallest])) smallest = r;
        if (smallest === i) break;
        const tmp = this.data[i];
        this.data[i] = this.data[smallest];
        this.data[smallest] = tmp;
        i = smallest;
      }
    }
    return top;
  }
}

interface ParentStep {
  prevLabelId: number;
  nextNodeId: string;
  nextCrossed: 0 | 1;
  edge: SuperEdgeMeta;
  effWeight: number;
}

/**
 * Runs exact 2-state bi-objective Pareto-frontier reverse multi-source Dijkstra over `(hopWeight, superHops)`
 * from every `:TierZero` target in the Federated Super-Graph (Resolution C10a).
 *
 * Maintains a Pareto frontier of nondominated `(effHops, superHops)` labels per `(vertex, crossed)` state
 * (pruning `(w, h)` ONLY when an existing settled/queued label `(w0, h0)` dominates it in BOTH dimensions:
 * `w0 <= w && h0 <= h`). This guarantees strict hop-budget monotonicity: increasing `maxSuperHops` NEVER
 * makes a previously reachable `(entry, target)` pair disappear!
 */
function runReverseEffectiveHopDijkstra(
  index: FederationGraphIndex,
  disabledEdgeIds: Set<string>,
  weightOverrides: Map<string, number>,
  options: {
    maxSuperHops: number;
    includeIntraShardPaths: boolean;
    blockedNodeId?: string;
    targetIdsFilter?: Set<string>;
    countOnly?: boolean;
  }
): { paths: FederatedAttackPath[]; countByTarget: Map<string, number> } {
  const hasDisabled = disabledEdgeIds.size > 0;
  const hasWeights = weightOverrides.size > 0;
  const blocked = options.blockedNodeId;
  const targetFilter = options.targetIdsFilter;
  const countOnly = options.countOnly === true;

  const tierZeros = index.tierZeros;
  const entryById = index.entryById;
  const results: FederatedAttackPath[] = [];
  const countByTarget = new Map<string, number>();

  for (const tz of tierZeros) {
    if (targetFilter && !targetFilter.has(tz.id)) continue;
    if (blocked && tz.id === blocked) {
      countByTarget.set(tz.id, 0);
      continue;
    }

    const targetShard = index.targetShardMap.get(tz.id) ?? 'global';
    const initialCrossed: 0 | 1 =
      options.includeIntraShardPaths || targetShard === 'global' ? 1 : 0;

    // Pareto-frontier state: because the heap pops in ascending (effHops, superHops),
    // any already-settled label at `stateKey` has w0 <= cur.effHops, so `cur` is dominated
    // iff `cur.superHops >= minSettledSup.get(cur.stateKey)`!
    const minSettledSup = new Map<string, number>();
    const frontier = new Map<string, Array<{ eff: number; sup: number }>>();
    const bestGoalLabel = new Map<string, HeapItem>();
    const labelParent = new Map<number, ParentStep>();
    const reachedEntryIds = new Set<string>();
    const heap = new DijkstraMinHeap();
    let nextLabelId = 1;

    const startKey = `${tz.id}\x00${initialCrossed}`;
    const startLabelId = nextLabelId++;
    frontier.set(startKey, [{ eff: 0, sup: 0 }]);
    heap.push({
      labelId: startLabelId,
      stateKey: startKey,
      nodeId: tz.id,
      crossed: initialCrossed,
      effHops: 0,
      superHops: 0,
    });

    const nodeInParentChain = (labelId: number, candidateNodeId: string): boolean => {
      let curId = labelId;
      let guard = 0;
      while (curId > 0 && guard <= options.maxSuperHops + 2) {
        const step = labelParent.get(curId);
        if (!step) break;
        if (step.nextNodeId === candidateNodeId) return true;
        curId = step.prevLabelId;
        guard++;
      }
      return false;
    };

    while (heap.size > 0) {
      const cur = heap.pop()!;
      const settledSup = minSettledSup.get(cur.stateKey);
      if (settledSup !== undefined && cur.superHops >= settledSup) {
        continue;
      }
      minSettledSup.set(cur.stateKey, cur.superHops);
      if (!bestGoalLabel.has(cur.stateKey)) {
        bestGoalLabel.set(cur.stateKey, cur);
      }
      if (cur.crossed === 1 && cur.superHops > 0 && entryById.has(cur.nodeId)) {
        reachedEntryIds.add(cur.nodeId);
      }
      if (cur.superHops >= options.maxSuperHops) continue;

      const incoming = index.baseRevAdj.get(cur.nodeId);
      if (!incoming) continue;

      for (const meta of incoming) {
        if (hasDisabled && disabledEdgeIds.has(meta.edgeId)) continue;
        const prevNode = meta.fromId;
        if (prevNode === cur.nodeId) continue;
        if (blocked && (prevNode === blocked || meta.toId === blocked)) continue;
        // Prevent revisiting a node across a state transition (ensures simple vertex paths)
        if (prevNode === tz.id || nodeInParentChain(cur.labelId, prevNode)) continue;

        const weight = hasWeights
          ? Math.max(1, weightOverrides.get(meta.edgeId) ?? meta.hopWeight)
          : meta.hopWeight;

        const nextCrossed: 0 | 1 =
          cur.crossed === 1
            ? 1
            : meta.isGlobal || (meta.shardId !== 'global' && meta.shardId !== targetShard)
              ? 1
              : 0;

        const nextEff = cur.effHops + weight;
        const nextSup = cur.superHops + 1;
        const nextKey = `${prevNode}\x00${nextCrossed}`;

        // 1. Check dominance against already-settled Pareto labels at nextKey (w0 <= nextEff guaranteed)
        const nextSettledSup = minSettledSup.get(nextKey);
        if (nextSettledSup !== undefined && nextSup >= nextSettledSup) continue;

        // 2. Check dominance against active queued/settled Pareto frontier at nextKey (w0 <= nextEff && h0 <= nextSup)
        let fl = frontier.get(nextKey);
        if (fl) {
          let dominated = false;
          for (let fi = 0; fi < fl.length; fi++) {
            const f = fl[fi];
            if (f.eff <= nextEff && f.sup <= nextSup) {
              dominated = true;
              break;
            }
          }
          if (dominated) continue;
          // Evict any previously queued entry strictly dominated by (nextEff, nextSup)
          let writeIdx = 0;
          for (let fi = 0; fi < fl.length; fi++) {
            const f = fl[fi];
            if (!(nextEff <= f.eff && nextSup <= f.sup)) {
              fl[writeIdx++] = f;
            }
          }
          fl.length = writeIdx;
          fl.push({ eff: nextEff, sup: nextSup });
        } else {
          fl = [{ eff: nextEff, sup: nextSup }];
          frontier.set(nextKey, fl);
        }

        const nextLabel = nextLabelId++;
        labelParent.set(nextLabel, {
          prevLabelId: cur.labelId,
          nextNodeId: cur.nodeId,
          nextCrossed: cur.crossed,
          edge: meta,
          effWeight: weight,
        });
        heap.push({
          labelId: nextLabel,
          stateKey: nextKey,
          nodeId: prevNode,
          crossed: nextCrossed,
          effHops: nextEff,
          superHops: nextSup,
        });
      }
    }

    if (countOnly) {
      countByTarget.set(tz.id, reachedEntryIds.size);
      continue;
    }

    // Reconstruct exact minimum effective-hop paths ONLY for entries reached during reverse Dijkstra
    let tzPathCount = 0;
    for (const entryId of reachedEntryIds) {
      const entry = entryById.get(entryId);
      if (!entry || entry.id === tz.id) continue;
      if (blocked && entry.id === blocked) continue;

      const goalKey = `${entry.id}\x001`;
      const goalItem = bestGoalLabel.get(goalKey);
      if (!goalItem) continue;

      const portalChain: string[] = [entry.id];
      const edgeIds: string[] = [];
      const shardsOrdered: string[] = [];
      const seenShards = new Set<string>();
      let minCutCost = Number.POSITIVE_INFINITY;

      let curLabelId = goalItem.labelId;
      let valid = true;
      let guard = 0;
      while (guard <= options.maxSuperHops + 2) {
        const step = labelParent.get(curLabelId);
        if (!step) {
          if (curLabelId !== startLabelId) valid = false;
          break;
        }
        edgeIds.push(step.edge.edgeId);
        portalChain.push(step.nextNodeId);
        if (step.edge.shardId && step.edge.shardId !== 'global' && !seenShards.has(step.edge.shardId)) {
          seenShards.add(step.edge.shardId);
          shardsOrdered.push(step.edge.shardId);
        }
        if (step.edge.minCutCost < minCutCost) {
          minCutCost = step.edge.minCutCost;
        }
        curLabelId = step.prevLabelId;
        guard++;
      }

      if (!valid || edgeIds.length === 0) continue;
      if (targetShard !== 'global' && !seenShards.has(targetShard)) {
        seenShards.add(targetShard);
        shardsOrdered.push(targetShard);
      }

      tzPathCount++;
      results.push({
        id: `${entry.id}=>${tz.id}`,
        entryId: entry.id,
        targetId: tz.id,
        internetExposed: entry.id === 'entry:internet' || entry.internetExposed,
        superHops: edgeIds.length,
        effectiveHops: goalItem.effHops,
        shardsTraversed: shardsOrdered,
        portalChain,
        edgeIds,
        minCutCost,
      });
    }
    countByTarget.set(tz.id, tzPathCount);
  }

  if (!countOnly) {
    results.sort((a, b) => {
      if (a.internetExposed !== b.internetExposed) return a.internetExposed ? -1 : 1;
      if (a.effectiveHops !== b.effectiveHops) return a.effectiveHops - b.effectiveHops;
      if (a.superHops !== b.superHops) return a.superHops - b.superHops;
      return a.id.localeCompare(b.id);
    });
  }

  return { paths: results, countByTarget };
}

/**
 * Exact unbounded BFS on a shard's full `CompiledGraph` skipping all edges whose `cutId`
 * belongs to `excludedCuts` (used when `shardGraphs` is supplied without open shard drivers).
 */
function bfsShardShortestWithoutCuts(
  graph: CompiledGraph,
  fromId: string,
  toId: string,
  excludedCuts: Set<string>,
  maxHops = Number.POSITIVE_INFINITY
): number | null {
  if (fromId === toId) return 0;
  const adj = new Map<string, GraphEdge[]>();
  for (const e of graph.edges) {
    if (isEdgeRemediable(e) && e.cutId && excludedCuts.has(e.cutId)) continue;
    let list = adj.get(e.from);
    if (!list) {
      list = [];
      adj.set(e.from, list);
    }
    list.push(e);
  }
  const dist = new Map<string, number>([[fromId, 0]]);
  const q: string[] = [fromId];
  for (let qi = 0; qi < q.length; qi++) {
    const u = q[qi];
    const d = dist.get(u)!;
    if (d >= maxHops) continue;
    const outs = adj.get(u);
    if (!outs) continue;
    for (const e of outs) {
      if (e.to === toId) return d + 1;
      if (!dist.has(e.to)) {
        dist.set(e.to, d + 1);
        q.push(e.to);
      }
    }
  }
  return null;
}

/**
 * Resolves exactly which super-edges are broken or rerouted by a set of applied cuts,
 * enforcing Resolution C10b:
 * - GLOBAL_TRUST edges break immediately if `cutId ∈ cutSet`.
 * - Shard-internal super-edges break immediately ONLY if some `c ∈ cutSet` is in `exactSingleCutIds`.
 * - Otherwise, if any `c ∈ cutSet` hits `pathCutIds`, lazily re-verifies on that single shard
 *   via `shardDrivers.get(shardId).withSimulatedCuts(...)` (or `shardGraphs.get(shardId)` BFS).
 * - If no shard oracle is available and `cutId ∉ exactSingleCutIds`, conservatively keeps the
 *   super-edge ALIVE (never falsely breaks a dual-path shard!).
 */
async function resolveSuperEdgeEffectsForCuts(
  index: FederationGraphIndex,
  cutIds: string[],
  options: {
    shardDrivers?: Map<string, RelateDriver>;
    shardGraphs?: Map<string, CompiledGraph>;
    shardCheckCache: Map<string, { broken: boolean; newHops?: number; verified: boolean }>;
    /** Optional scope restriction so a shard-local choke candidate only evaluates against its own shard. */
    restrictScope?: { scope: 'global' | 'shard'; shardId?: string; candidateCutId: string };
  }
): Promise<{
  disabledEdgeIds: Set<string>;
  weightOverrides: Map<string, number>;
  verifiedOnShard: boolean;
}> {
  const disabledEdgeIds = new Set<string>();
  const weightOverrides = new Map<string, number>();
  let verifiedOnShard = false;

  if (cutIds.length === 0) {
    return { disabledEdgeIds, weightOverrides, verifiedOnShard };
  }

  const cutSet = new Set(cutIds);
  // O(1) indexed lookup of touched super-edges by cutId (avoids scanning all E super-edges per candidate!)
  const touchedEdges = new Map<string, SuperEdgeMeta>();
  for (const cid of cutSet) {
    const list = index.edgesByCutId.get(cid);
    if (!list) continue;
    for (const meta of list) {
      touchedEdges.set(meta.edgeId, meta);
    }
  }

  for (const meta of touchedEdges.values()) {
    const effectiveCuts = meta.pathCutIds.filter((c) => {
      if (!cutSet.has(c)) return false;
      if (options.restrictScope && c === options.restrictScope.candidateCutId) {
        if (options.restrictScope.scope === 'global' && !meta.isGlobal) return false;
        if (
          options.restrictScope.scope === 'shard' &&
          (meta.isGlobal || meta.shardId !== options.restrictScope.shardId)
        ) {
          return false;
        }
      }
      return true;
    });
    if (effectiveCuts.length === 0) continue;

    // 1. Global trust edge: direct exact cut
    if (meta.isGlobal) {
      disabledEdgeIds.add(meta.edgeId);
      continue;
    }

    // 2. Fast Path: Proven exact single cut at extraction time
    if (effectiveCuts.some((c) => meta.exactSingleCutIds.includes(c))) {
      disabledEdgeIds.add(meta.edgeId);
      verifiedOnShard = true;
      continue;
    }

    // 3. Resolution C10b: Lazy shard-local MVCC re-verification (never naively delete!)
    const activeShardCuts = [...cutSet].filter((c) => {
      if (options.restrictScope && c === options.restrictScope.candidateCutId) {
        return options.restrictScope.scope === 'shard' && meta.shardId === options.restrictScope.shardId;
      }
      return true;
    });
    const sortedKeyPrefix = [...activeShardCuts].sort().join(',');
    const cacheKey = `${meta.shardId}|${meta.localFromId}|${meta.localToId}|${sortedKeyPrefix}`;
    let cached = options.shardCheckCache.get(cacheKey);
    if (!cached) {
      const shardDriver = options.shardDrivers?.get(meta.shardId);
      const shardGraph = options.shardGraphs?.get(meta.shardId);
      if (shardDriver) {
        const res = await shardDriver.withSimulatedCuts(activeShardCuts, (q) =>
          q(CHECK_SHARD_PAIR_QUERY, { fromId: meta.localFromId, toId: meta.localToId })
        );
        if (res.rows.length === 0) {
          cached = { broken: true, verified: true };
        } else {
          cached = {
            broken: false,
            newHops: Math.max(1, Number(res.rows[0]?.hops ?? meta.hopWeight)),
            verified: true,
          };
        }
      } else if (shardGraph) {
        const newHops = bfsShardShortestWithoutCuts(
          shardGraph,
          meta.localFromId,
          meta.localToId,
          new Set(activeShardCuts)
        );
        cached =
          newHops === null
            ? { broken: true, verified: true }
            : { broken: false, newHops: Math.max(1, newHops), verified: true };
      } else {
        // Conservative: never falsely break a multi-path shard super-edge without verification!
        cached = { broken: false, verified: false };
      }
      options.shardCheckCache.set(cacheKey, cached);
    }

    if (cached.verified) verifiedOnShard = true;
    if (cached.broken) {
      disabledEdgeIds.add(meta.edgeId);
    } else if (cached.newHops !== undefined && cached.newHops !== meta.hopWeight) {
      weightOverrides.set(meta.edgeId, cached.newHops);
    }
  }

  return { disabledEdgeIds, weightOverrides, verifiedOnShard };
}

/**
 * Analyzes a Federated Portal Super-Graph in Relate 1.5.0:
 * 1. Verifies live graph reachability via bound-pivot Cypher 25 `ANY SHORTEST` on `driver`.
 * 2. Computes 100% exact minimum effective-hop cross-cluster paths via 2-state reverse
 *    multi-source Dijkstra over `hopWeight` (Resolution C10a).
 * 3. Ranks global & shard-local cross-cluster choke points (including shared IAM/registry
 *    portals reaching N clusters) with lazy shard-local MVCC re-verification whenever
 *    `cutId ∉ exactSingleCutIds` (Resolution C10b).
 */
export async function analyzeFederatedSuperGraph(
  driver: RelateDriver,
  superGraph: CompiledGraph,
  options?: AnalyzeFederationOptions
): Promise<FederationReport> {
  const maxSuperHops = options?.maxSuperHops ?? 12;
  const maxChokeCandidates = options?.maxChokeCandidates ?? 20;
  const includeIntraShardPaths = options?.includeIntraShardPaths ?? false;
  const appliedCutIds = options?.cutIds ?? [];
  const shardCheckCache = new Map<string, { broken: boolean; newHops?: number; verified: boolean }>();

  const index = resolveFederationIndex(superGraph);

  // Resolve any initially applied cuts (respecting Resolution C10b!)
  const baseCutEffects = await resolveSuperEdgeEffectsForCuts(index, appliedCutIds, {
    shardDrivers: options?.shardDrivers,
    shardGraphs: options?.shardGraphs,
    shardCheckCache,
  });

  // Collect exact Relate edge cutIds/fromIds for disabled super-edges so Relate query reflects appliedCutIds
  const relateDisabledCutIds: string[] = [];
  const relateDisabledFromIds = new Set<string>();
  if (baseCutEffects.disabledEdgeIds.size > 0) {
    const edgeById = new Map(superGraph.edges.map((e) => [e.id, e]));
    for (const eid of baseCutEffects.disabledEdgeIds) {
      const e = edgeById.get(eid);
      if (e) {
        if (e.cutId) relateDisabledCutIds.push(e.cutId);
        relateDisabledFromIds.add(e.from);
      }
    }
  }

  // Phase 1: Live Relate Cypher 25 reachability check
  const relateRes = await driver.withSimulatedCuts(
    relateDisabledCutIds,
    (q) => q(CYPHER_QUERIES.shortestPathsToTierZero),
    relateDisabledFromIds.size > 0 ? { fromIds: [...relateDisabledFromIds] } : undefined
  );
  const relateQueryMs = Number(relateRes.elapsedMs.toFixed(3));

  // Phase 2: Exact 2-state reverse multi-source Dijkstra over hopWeight (Resolution C10a)
  const tDijk0 = performance.now();
  const baseDijkstra = runReverseEffectiveHopDijkstra(
    index,
    baseCutEffects.disabledEdgeIds,
    baseCutEffects.weightOverrides,
    { maxSuperHops, includeIntraShardPaths }
  );
  const crossClusterPaths = baseDijkstra.paths;
  const baselineCountByTarget = baseDijkstra.countByTarget;
  const dijkstraMs = Number((performance.now() - tDijk0).toFixed(3));

  // Phase 3: Exact Dirty-Target Cross-Cluster Choke-Point Evaluation (Resolution C10b)
  const clusterKeyForTarget = (targetId: string): string => {
    const tShard = index.targetShardMap.get(targetId) ?? 'global';
    return tShard === 'global' ? targetId : tShard;
  };
  const baselineCountByCluster = new Map<string, number>();
  for (const [tzId, cnt] of baselineCountByTarget.entries()) {
    if (cnt <= 0) continue;
    const ck = clusterKeyForTarget(tzId);
    baselineCountByCluster.set(ck, (baselineCountByCluster.get(ck) ?? 0) + cnt);
  }
  const appliedSet = new Set(appliedCutIds);

  interface ChokeCandidate {
    cutId: string;
    scope: 'global' | 'shard';
    shardId?: string;
    portalNodeId?: string;
    hitPaths: number;
    affectedTargetIds: Set<string>;
  }

  const candidateMap = new Map<string, ChokeCandidate>();

  for (const p of crossClusterPaths) {
    const seenInPath = new Set<string>();

    // Edge-level cutId candidates (GLOBAL_TRUST + shard-internal pathCutIds)
    for (const eid of p.edgeIds) {
      const meta = index.edgeMeta.get(eid);
      if (!meta) continue;
      for (const cid of meta.pathCutIds) {
        if (!cid || appliedSet.has(cid)) continue;
        const candKey = meta.isGlobal ? `global:${cid}` : `shard:${meta.shardId}:${cid}`;
        let c = candidateMap.get(candKey);
        if (!c) {
          c = {
            cutId: cid,
            scope: meta.isGlobal ? 'global' : 'shard',
            shardId: meta.isGlobal ? undefined : meta.shardId,
            hitPaths: 0,
            affectedTargetIds: new Set(),
          };
          candidateMap.set(candKey, c);
        }
        if (!seenInPath.has(candKey)) {
          seenInPath.add(candKey);
          c.hitPaths += 1;
          c.affectedTargetIds.add(p.targetId);
        }
      }
    }

    // Shared portal vertex choke-point candidates (e.g. 1 shared CI/CD IAM role reaching 38 clusters)
    for (let i = 1; i < p.portalChain.length - 1; i++) {
      const pid = p.portalChain[i];
      if (!index.portalIds.has(pid)) continue;
      const portalCutId = `portal:${pid}`;
      if (appliedSet.has(portalCutId)) continue;
      const candKey = `portal:${pid}`;
      let c = candidateMap.get(candKey);
      if (!c) {
        c = {
          cutId: portalCutId,
          scope: 'global',
          portalNodeId: pid,
          hitPaths: 0,
          affectedTargetIds: new Set(),
        };
        candidateMap.set(candKey, c);
      }
      if (!seenInPath.has(candKey)) {
        seenInPath.add(candKey);
        c.hitPaths += 1;
        c.affectedTargetIds.add(p.targetId);
      }
    }
  }

  const rankedCandidates = [...candidateMap.values()]
    .sort((a, b) => b.hitPaths - a.hitPaths || a.cutId.localeCompare(b.cutId))
    .slice(0, Math.max(maxChokeCandidates * 2, 30));

  const globalChokePoints: FederatedChokePoint[] = [];

  for (const cand of rankedCandidates) {
    let survivingAffectedByTarget: Map<string, number> | null = null;
    let verifiedOnShard = false;

    if (cand.portalNodeId) {
      survivingAffectedByTarget = runReverseEffectiveHopDijkstra(
        index,
        baseCutEffects.disabledEdgeIds,
        baseCutEffects.weightOverrides,
        {
          maxSuperHops,
          includeIntraShardPaths,
          blockedNodeId: cand.portalNodeId,
          targetIdsFilter: cand.affectedTargetIds,
          countOnly: true,
        }
      ).countByTarget;
      verifiedOnShard = false;
    } else {
      const trialEffects = await resolveSuperEdgeEffectsForCuts(
        index,
        [...appliedCutIds, cand.cutId],
        {
          shardDrivers: options?.shardDrivers,
          shardGraphs: options?.shardGraphs,
          shardCheckCache,
          restrictScope: {
            scope: cand.scope,
            shardId: cand.shardId,
            candidateCutId: cand.cutId,
          },
        }
      );
      verifiedOnShard = trialEffects.verifiedOnShard;

      // Exact short-circuit: if candidate disabled zero new super-edges, zero paths can be broken!
      let brokeAnyNewEdge = false;
      for (const eid of trialEffects.disabledEdgeIds) {
        if (!baseCutEffects.disabledEdgeIds.has(eid)) {
          brokeAnyNewEdge = true;
          break;
        }
      }

      if (brokeAnyNewEdge) {
        const mergedDisabled =
          baseCutEffects.disabledEdgeIds.size === 0
            ? trialEffects.disabledEdgeIds
            : new Set<string>([...baseCutEffects.disabledEdgeIds, ...trialEffects.disabledEdgeIds]);
        const mergedWeights =
          baseCutEffects.weightOverrides.size === 0 && trialEffects.weightOverrides.size === 0
            ? baseCutEffects.weightOverrides
            : new Map<string, number>([
                ...baseCutEffects.weightOverrides,
                ...trialEffects.weightOverrides,
              ]);
        survivingAffectedByTarget = runReverseEffectiveHopDijkstra(
          index,
          mergedDisabled,
          mergedWeights,
          {
            maxSuperHops,
            includeIntraShardPaths,
            targetIdsFilter: cand.affectedTargetIds,
            countOnly: true,
          }
        ).countByTarget;
      }
    }

    let pathsBroken = 0;
    let clustersProtected = 0;
    if (survivingAffectedByTarget) {
      const clusterDelta = new Map<string, number>();
      for (const tzId of cand.affectedTargetIds) {
        const before = baselineCountByTarget.get(tzId) ?? 0;
        const after = survivingAffectedByTarget.get(tzId) ?? 0;
        const diff = Math.max(0, before - after);
        if (diff > 0) {
          pathsBroken += diff;
          const ck = clusterKeyForTarget(tzId);
          clusterDelta.set(ck, (clusterDelta.get(ck) ?? 0) + diff);
        }
      }
      for (const [ck, brokenForCluster] of clusterDelta.entries()) {
        const totalBefore = baselineCountByCluster.get(ck) ?? 0;
        if (totalBefore > 0 && totalBefore - brokenForCluster <= 0) {
          clustersProtected += 1;
        }
      }
    }

    globalChokePoints.push({
      cutId: cand.cutId,
      scope: cand.scope,
      ...(cand.shardId ? { shardId: cand.shardId } : {}),
      pathsBroken,
      clustersProtected,
      verifiedOnShard,
    });
  }

  globalChokePoints.sort((a, b) => {
    if (b.pathsBroken !== a.pathsBroken) return b.pathsBroken - a.pathsBroken;
    if (b.clustersProtected !== a.clustersProtected) return b.clustersProtected - a.clustersProtected;
    if (a.scope !== b.scope) return a.scope === 'global' ? -1 : 1;
    return a.cutId.localeCompare(b.cutId);
  });

  const superNodes = superGraph.nodes.length;
  const superEdges = superGraph.edges.length;
  const compressionRatio = Number(
    (index.totalEffectiveAssets / Math.max(1, superNodes)).toFixed(2)
  );

  return {
    shardCount: index.shardCount,
    totalEffectiveAssets: index.totalEffectiveAssets,
    totalEffectiveEdges: index.totalEffectiveEdges,
    superNodes,
    superEdges,
    compressionRatio,
    crossClusterPaths,
    globalChokePoints: globalChokePoints.slice(0, maxChokeCandidates),
    relateQueryMs,
    dijkstraMs,
  };
}
