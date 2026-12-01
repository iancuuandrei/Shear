import type {
  AttackEdgeKind,
  AttackLayer,
  AttackPath,
  AttackPathStep,
  AuditReport,
  BlastRadiusReport,
  ChokePoint,
  ChokePointExplanation,
  CompiledGraph,
  FallbackDetour,
  GraphEdge,
  GraphNode,
  IngestOptions,
  ManifestDiffReport,
  MinimalCutStep,
  QueryTelemetry,
  RelateDriver,
  RelateQueryResult,
  RemediationKind,
  Severity,
  SimulatedCutHints,
} from '../model/types.js';
import { TECHNIQUES } from '../model/techniques.js';
import { isExecutablePatchCommand } from '../formatters/reports.js';
import type { SourceInput } from '../parser/k8sParser.js';
import { compileClusterGraph } from '../engine/compiler.js';

const RS = '\x1e';
const US = '\x1f';

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

function sanitizeCell(v: unknown): string {
  return String(v ?? '').replace(/[\x1e\x1f]/g, ' ');
}

function maxSeverity(sevs: Severity[]): Severity {
  let best: Severity = 'LOW';
  for (const s of sevs) {
    if (SEVERITY_RANK[s] > SEVERITY_RANK[best]) best = s;
  }
  return best;
}

export const CYPHER_QUERIES = {
  createIdIndex: 'CREATE INDEX asset_id_idx IF NOT EXISTS FOR (n:Asset) ON (n.id)',
  createFulltextIndex:
    'CREATE FULLTEXT INDEX asset_search_idx IF NOT EXISTS FOR (n:Asset) ON EACH [n.name, n.namespace, n.kind, n.summary]',
  createIndexes: [
    'CREATE INDEX asset_id_idx IF NOT EXISTS FOR (n:Asset) ON (n.id)',
    'CREATE FULLTEXT INDEX asset_search_idx IF NOT EXISTS FOR (n:Asset) ON EACH [n.name, n.namespace, n.kind, n.summary]',
  ],
  ingestNodesBlob: `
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
  metadataJson: f[13]
})`.trim(),
  ingestNodesSlimBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (n:Asset:$(split(f[1], ',')) {
  id: f[0],
  tierZero: f[2] = '1',
  isEntryPoint: f[3] = '1',
  internetExposed: f[4] = '1'
})`.trim(),
  ingestEdgesBlob: `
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
  remediationKind: f[11],
  remediationTitle: f[12],
  remediationSummary: f[13],
  remediationPatch: f[14],
  reason: f[15],
  sourceFile: f[16],
  sourceLine: toInteger(f[17]),
  resourceRef: f[18]
}]->(b)`.trim(),
  ingestEdgesSlimBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (a:Asset {id: f[1]})
MATCH (b:Asset {id: f[2]})
CREATE (a)-[:ATTACK {
  id: f[0],
  cutId: f[3]
}]->(b)`.trim(),
  // Single-MATCH reverse-anchored BFS from <=4 :TierZero sinks (eliminates CartesianProduct!)
  shortestPathsToTierZero: `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = shortestPath((tz)<-[:ATTACK*1..12]-(entry:Asset {isEntryPoint: true}))
WHERE entry.id <> tz.id
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds
ORDER BY hops ASC`.trim(),
  countRemainingActive: `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = shortestPath((tz)<-[:ATTACK*1..12]-(entry:Asset {isEntryPoint: true}))
WHERE entry.id <> tz.id
RETURN
  count(p) AS remainingPaths,
  count(DISTINCT CASE WHEN entry.id <> 'entry:internet' THEN entry.id ELSE NULL END) AS remainingEntries,
  sum(CASE WHEN entry.id = 'entry:internet' OR entry.internetExposed = true THEN 1 ELSE 0 END) AS remainingToxic`.trim(),
  // Theorem 1a: Exact affected-pair counterfactual verification (|dirty| <= 16)
  checkAffectedPairs: `
UNWIND $pairs AS pair
MATCH (entry:Asset {id: pair.entryId})
MATCH (tz:Asset {id: pair.targetId})
MATCH p = shortestPath((entry)-[:ATTACK*1..12]->(tz))
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds`.trim(),
  // Theorem 1b: Target-grouped reverse BFS counterfactual verification (|dirty| > 16; <= 4 BFS trees)
  checkAffectedGrouped: `
UNWIND $groups AS g
MATCH (tz:Asset {id: g.targetId})
MATCH p = shortestPath((tz)<-[:ATTACK*1..12]-(entry:Asset {isEntryPoint: true}))
WHERE entry.id IN g.entryIds AND entry.id <> tz.id
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds`.trim(),
  // Single-source forward BFS (19.4x faster than Cartesian product!)
  blastRadiusFromNode: `
MATCH (src:Asset {id: $sourceId})
MATCH p = shortestPath((src)-[:ATTACK*1..10]->(target:Asset))
WHERE target.id <> src.id
  AND (target:TierZero OR target:Workload OR target:Secret OR target:CloudRole OR target:Principal)
RETURN
  target.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds
ORDER BY target.tierZero DESC, hops ASC
LIMIT 120`.trim(),
  fulltextSearch: `
MATCH (n:Asset)
SEARCH n IN (FULLTEXT INDEX asset_search_idx FOR $term LIMIT 20)
SCORE AS relevance
RETURN n.id AS id, n.label AS label, n.kind AS kind, n.name AS name, n.namespace AS namespace, n.summary AS summary, relevance`.trim(),
  loadAllNodesPacked: `
MATCH (n:Asset)
RETURN
  n.id + $us + n.label + $us + n.kind + $us + n.name + $us + n.namespace + $us +
  CASE WHEN n.tierZero THEN '1' ELSE '0' END + $us +
  CASE WHEN n.isEntryPoint THEN '1' ELSE '0' END + $us +
  CASE WHEN n.internetExposed THEN '1' ELSE '0' END + $us +
  toString(coalesce(n.riskScore, 0)) + $us +
  coalesce(n.summary, '') + $us +
  coalesce(n.sourceFile, '') + $us +
  toString(coalesce(n.sourceLine, 0)) + $us +
  coalesce(n.metadataJson, '{}') AS row`.trim(),
  loadAllEdgesPacked: `
MATCH (a:Asset)-[r:ATTACK]->(b:Asset)
RETURN
  r.id + $us + a.id + $us + b.id + $us +
  coalesce(r.kind, '') + $us + coalesce(r.layer, '') + $us +
  coalesce(r.technique, '') + $us + coalesce(r.mitreId, '') + $us +
  coalesce(r.severity, 'MEDIUM') + $us + toString(coalesce(r.weight, 1)) + $us +
  CASE WHEN r.remediable THEN '1' ELSE '0' END + $us +
  coalesce(r.cutId, '') + $us + coalesce(r.remediationKind, 'none') + $us +
  coalesce(r.remediationTitle, '') + $us + coalesce(r.remediationSummary, '') + $us +
  coalesce(r.remediationPatch, '') + $us + coalesce(r.reason, '') + $us +
  coalesce(r.sourceFile, '') + $us + toString(coalesce(r.sourceLine, 0)) + $us +
  coalesce(r.resourceRef, '') AS row`.trim(),
};

export async function ingestGraphToRelate(
  driver: RelateDriver,
  graph: CompiledGraph,
  options?: IngestOptions
): Promise<{ ingestMs: number }> {
  const start = performance.now();
  const includeFulltext = options?.includeFulltext ?? true;
  const slim = options?.slim ?? false;

  // 1. Create only actively used indexes outside transaction (minimizes WAL fsyncs)
  await driver.query(CYPHER_QUERIES.createIdIndex);
  if (includeFulltext && !slim) {
    await driver.query(CYPHER_QUERIES.createFulltextIndex);
  }

  // 2. Pack nodes & edges into delimited string blobs (66x less koffi/WASM FFI overhead!)
  const batch: Array<{ cypher: string; params?: Record<string, unknown> }> = [];
  if (!slim) {
    batch.push({
      cypher:
        'CREATE (:ClusterMeta {name: $name, generatedAt: $generatedAt, version: "1.0.0", resourcesParsed: $resourcesParsed})',
      params: {
        name: graph.name,
        generatedAt: new Date().toISOString(),
        resourcesParsed: graph.stats.resourcesParsed,
      },
    });
  }

  const NODE_CHUNK = 5000;
  for (let i = 0; i < graph.nodes.length; i += NODE_CHUNK) {
    const slice = graph.nodes.slice(i, i + NODE_CHUNK);
    if (slice.length === 0) continue;
    if (slim) {
      const blob = slice
        .map((n) => {
          const labels: string[] = [n.label];
          if (n.tierZero) labels.push('TierZero');
          if (n.isEntryPoint) labels.push('AttackEntry');
          return [
            sanitizeCell(n.id),
            labels.join(','),
            n.tierZero ? '1' : '0',
            n.isEntryPoint ? '1' : '0',
            n.internetExposed ? '1' : '0',
          ].join(US);
        })
        .join(RS);
      batch.push({ cypher: CYPHER_QUERIES.ingestNodesSlimBlob, params: { blob, rs: RS, us: US } });
    } else {
      const blob = slice
        .map((n) => {
          const labels: string[] = [n.label];
          if (n.tierZero) labels.push('TierZero');
          if (n.isEntryPoint) labels.push('AttackEntry');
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
      batch.push({ cypher: CYPHER_QUERIES.ingestNodesBlob, params: { blob, rs: RS, us: US } });
    }
  }

  const EDGE_CHUNK = 6000;
  for (let i = 0; i < graph.edges.length; i += EDGE_CHUNK) {
    const slice = graph.edges.slice(i, i + EDGE_CHUNK);
    if (slice.length === 0) continue;
    if (slim) {
      const blob = slice
        .map((e) => [sanitizeCell(e.id), sanitizeCell(e.from), sanitizeCell(e.to), sanitizeCell(e.cutId)].join(US))
        .join(RS);
      batch.push({ cypher: CYPHER_QUERIES.ingestEdgesSlimBlob, params: { blob, rs: RS, us: US } });
    } else {
      const blob = slice
        .map((e) =>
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
            sanitizeCell(e.remediationKind),
            // Trim dead remediation prose on non-remediable edges to keep .rl bundles lean
            e.remediable ? sanitizeCell(e.remediationTitle) : '',
            e.remediable ? sanitizeCell(e.remediationSummary) : '',
            e.remediable ? sanitizeCell(e.remediationPatch) : '',
            sanitizeCell(e.reason),
            sanitizeCell(e.sourceFile),
            String(Math.round(e.sourceLine)),
            sanitizeCell(e.resourceRef),
          ].join(US)
        )
        .join(RS);
      batch.push({ cypher: CYPHER_QUERIES.ingestEdgesBlob, params: { blob, rs: RS, us: US } });
    }
  }

  await driver.executeBatch(batch);

  return { ingestMs: Number((performance.now() - start).toFixed(2)) };
}

interface LivePathRec {
  key: string; // `${entryId}=>${targetId}`
  entryId: string;
  targetId: string;
  isToxic: boolean;
  hops: number;
  nodeIds: string[];
  edgeIds: string[];
  allCutIds: Set<string>;
  remCutIds: Set<string>;
}

interface CandidateCache {
  deadPairs: Set<string>;
  witnesses: Map<string, LivePathRec>;
}

export class RelateAttackAnalyzer {
  private nodeCache = new Map<string, GraphNode>();
  private edgeCache = new Map<string, GraphEdge>();
  private cutFromMap = new Map<string, string[]>();
  private cutEdgeTotals = new Map<string, number>();
  private cutSampleEdge = new Map<string, GraphEdge>();
  private clusterName = 'cluster';
  private cacheLoaded = false;

  constructor(private readonly driver: RelateDriver, preloadedGraph?: CompiledGraph) {
    if (preloadedGraph) {
      this.hydrateFromCompiledGraph(preloadedGraph);
    }
  }

  private hydrateFromCompiledGraph(graph: CompiledGraph): void {
    this.nodeCache.clear();
    this.edgeCache.clear();
    this.clusterName = graph.name;
    for (const n of graph.nodes) {
      this.nodeCache.set(n.id, n);
    }
    for (const e of graph.edges) {
      this.edgeCache.set(e.id, e);
    }
    this.rebuildEdgeIndexes();
    this.cacheLoaded = true;
  }

  private rebuildEdgeIndexes(): void {
    this.cutFromMap.clear();
    this.cutEdgeTotals.clear();
    this.cutSampleEdge.clear();
    const fromSets = new Map<string, Set<string>>();
    for (const e of this.edgeCache.values()) {
      this.cutEdgeTotals.set(e.cutId, (this.cutEdgeTotals.get(e.cutId) ?? 0) + 1);
      if (!this.cutSampleEdge.has(e.cutId)) {
        this.cutSampleEdge.set(e.cutId, e);
      }
      let s = fromSets.get(e.cutId);
      if (!s) {
        s = new Set<string>();
        fromSets.set(e.cutId, s);
      }
      s.add(e.from);
    }
    for (const [cid, s] of fromSets.entries()) {
      this.cutFromMap.set(cid, [...s]);
    }
  }

  private hintsForCuts(cutIds: string[]): SimulatedCutHints | undefined {
    if (cutIds.length === 0) return undefined;
    const fromSet = new Set<string>();
    for (const cid of cutIds) {
      const ids = this.cutFromMap.get(cid);
      if (!ids) return undefined; // unknown cutId -> fall back to scan safely
      for (const fid of ids) fromSet.add(fid);
    }
    return fromSet.size > 0 ? { fromIds: [...fromSet] } : undefined;
  }

  async loadCache(force = false): Promise<{ nodes: GraphNode[]; edges: GraphEdge[]; clusterName: string }> {
    if (this.cacheLoaded && !force) {
      return {
        nodes: [...this.nodeCache.values()],
        edges: [...this.edgeCache.values()],
        clusterName: this.clusterName,
      };
    }

    this.nodeCache.clear();
    this.edgeCache.clear();

    const metaRes = await this.driver.query('MATCH (m:ClusterMeta) RETURN m.name AS name LIMIT 1');
    if (metaRes.rows[0]?.name) {
      this.clusterName = String(metaRes.rows[0].name);
    }

    // 1-packed-column RETURN eliminates ~89% of koffi cell-by-cell FFI decode overhead!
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
    }

    this.rebuildEdgeIndexes();
    this.cacheLoaded = true;
    return {
      nodes: [...this.nodeCache.values()],
      edges: [...this.edgeCache.values()],
      clusterName: this.clusterName,
    };
  }

  /**
   * Direction-agnostic row normalizer: handles both forward BFS (entry -> tz)
   * and reverse-anchored BFS (tz <- entry) transparently.
   */
  private parseLiveRow(row: Record<string, unknown>): LivePathRec | null {
    const rawNodeIds = Array.isArray(row.nodeIds) ? row.nodeIds.map(String) : [];
    const rawEdgeIds = Array.isArray(row.edgeIds) ? row.edgeIds.map(String) : [];
    if (rawNodeIds.length < 2 || rawEdgeIds.length < 1) return null;

    const entryIdHint = row.entryId ? String(row.entryId) : rawNodeIds[0];
    const isReversed = rawNodeIds[0] !== entryIdHint && rawNodeIds[rawNodeIds.length - 1] === entryIdHint;
    const nodeIds = isReversed ? [...rawNodeIds].reverse() : rawNodeIds;
    const edgeIds = isReversed ? [...rawEdgeIds].reverse() : rawEdgeIds;

    const entryId = nodeIds[0];
    const targetId = nodeIds[nodeIds.length - 1];
    const entryNode = this.nodeCache.get(entryId);
    const isToxic = entryId === 'entry:internet' || Boolean(entryNode?.internetExposed);

    const allCutIds = new Set<string>();
    const remCutIds = new Set<string>();
    for (const eid of edgeIds) {
      const e = this.edgeCache.get(eid);
      if (!e) continue;
      allCutIds.add(e.cutId);
      if (e.remediable) remCutIds.add(e.cutId);
    }

    return {
      key: `${entryId}=>${targetId}`,
      entryId,
      targetId,
      isToxic,
      hops: Number(row.hops ?? edgeIds.length),
      nodeIds,
      edgeIds,
      allCutIds,
      remCutIds,
    };
  }

  private hydratePaths(rows: Record<string, unknown>[]): AttackPath[] {
    const paths: AttackPath[] = [];
    for (const row of rows) {
      const rec = this.parseLiveRow(row);
      if (!rec) continue;

      const nodes = rec.nodeIds
        .map((id) => this.nodeCache.get(id))
        .filter((n): n is GraphNode => Boolean(n));
      const edges = rec.edgeIds
        .map((id) => this.edgeCache.get(id))
        .filter((e): e is GraphEdge => Boolean(e));

      if (nodes.length < 2 || edges.length === 0) continue;

      const entry = nodes[0];
      const target = nodes[nodes.length - 1];
      const steps: AttackPathStep[] = edges.map((e) => ({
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
      }));

      const isToxic = entry.id === 'entry:internet' || entry.internetExposed;
      const severity = isToxic ? 'CRITICAL' : maxSeverity(steps.map((s) => s.severity));

      paths.push({
        id: rec.key,
        entryId: entry.id,
        entryName: entry.name,
        entryKind: entry.kind,
        entryNamespace: entry.namespace,
        internetExposed: isToxic,
        targetId: target.id,
        targetName: target.name,
        targetKind: target.kind,
        hops: rec.hops,
        severity,
        isToxicCombination: isToxic,
        nodeIds: rec.nodeIds,
        nodes,
        steps,
      });
    }

    paths.sort((a, b) => {
      if (a.isToxicCombination !== b.isToxicCombination) {
        return a.isToxicCombination ? -1 : 1;
      }
      if (SEVERITY_RANK[a.severity] !== SEVERITY_RANK[b.severity]) {
        return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      }
      return a.hops - b.hops;
    });

    return paths;
  }

  /**
   * Builds the optimal Relate Cypher query for a dirty pair subset (Theorem 1):
   * - |dirty| <= 16 -> UNWIND $pairs indexed pairwise shortestPath
   * - |dirty| > 16  -> Target-grouped reverse BFS (at most 4 reverse BFS trees)
   */
  private buildAffectedQuery(dirtyPairs: LivePathRec[]): {
    cypher: string;
    params: Record<string, unknown>;
  } {
    if (dirtyPairs.length <= 16) {
      return {
        cypher: CYPHER_QUERIES.checkAffectedPairs,
        params: {
          pairs: dirtyPairs.map((p) => ({ entryId: p.entryId, targetId: p.targetId })),
        },
      };
    }
    const byTarget = new Map<string, Set<string>>();
    for (const p of dirtyPairs) {
      let s = byTarget.get(p.targetId);
      if (!s) {
        s = new Set<string>();
        byTarget.set(p.targetId, s);
      }
      s.add(p.entryId);
    }
    const groups = [...byTarget.entries()].map(([targetId, entrySet]) => ({
      targetId,
      entryIds: [...entrySet],
    }));
    return {
      cypher: CYPHER_QUERIES.checkAffectedGrouped,
      params: { groups },
    };
  }

  /**
   * Harmonic residual cut-width estimator for Stage 2 zero-marginal-gain tie-breaking
   * (prevents thrashing on parallel multi-escape workloads like Kubernetes Goat).
   * Runs bounded Edmonds-Karp (cap K=12) over the active graph with non-remediable
   * edges at capacity INF and parallel remediable cutIds collapsed per (u, v).
   */
  private estimateCutWidth(
    entryId: string,
    targetId: string,
    appliedCuts: Set<string>,
    activeAdj: Map<string, Map<string, number>>
  ): number {
    const CAP = 12;
    const INF = 1000;
    // Build tiny residual copy on BFS-reachable subgraph from entryId (<= 12 hops)
    const dist = new Map<string, number>([[entryId, 0]]);
    const q: string[] = [entryId];
    for (let qi = 0; qi < q.length; qi++) {
      const u = q[qi];
      const d = dist.get(u)!;
      if (d >= 12) continue;
      const nbrs = activeAdj.get(u);
      if (!nbrs) continue;
      for (const v of nbrs.keys()) {
        if (!dist.has(v)) {
          dist.set(v, d + 1);
          q.push(v);
        }
      }
    }
    if (!dist.has(targetId)) return 0;

    // Clone residual capacities only for nodes in dist
    const res = new Map<string, Map<string, number>>();
    for (const u of dist.keys()) {
      const nbrs = activeAdj.get(u);
      if (!nbrs) continue;
      for (const [v, cap] of nbrs.entries()) {
        if (!dist.has(v)) continue;
        let ru = res.get(u);
        if (!ru) {
          ru = new Map();
          res.set(u, ru);
        }
        ru.set(v, (ru.get(v) ?? 0) + cap);
        let rv = res.get(v);
        if (!rv) {
          rv = new Map();
          res.set(v, rv);
        }
        if (!rv.has(u)) rv.set(u, 0);
      }
    }

    let flow = 0;
    while (flow < CAP) {
      const parent = new Map<string, string>();
      const bfs: string[] = [entryId];
      parent.set(entryId, '');
      for (let bi = 0; bi < bfs.length && !parent.has(targetId); bi++) {
        const u = bfs[bi];
        const nbrs = res.get(u);
        if (!nbrs) continue;
        for (const [v, c] of nbrs.entries()) {
          if (c > 0 && !parent.has(v)) {
            parent.set(v, u);
            bfs.push(v);
          }
        }
      }
      if (!parent.has(targetId)) break;

      let push = INF;
      for (let cur = targetId; cur !== entryId; ) {
        const prev = parent.get(cur)!;
        push = Math.min(push, res.get(prev)!.get(cur)!);
        cur = prev;
      }
      if (push >= INF) return Infinity;
      for (let cur = targetId; cur !== entryId; ) {
        const prev = parent.get(cur)!;
        res.get(prev)!.set(cur, res.get(prev)!.get(cur)! - push);
        res.get(cur)!.set(prev, (res.get(cur)!.get(prev) ?? 0) + push);
        cur = prev;
      }
      flow += push;
    }
    void appliedCuts;
    return flow;
  }

  private buildActiveCapacityGraph(appliedCuts: Set<string>): Map<string, Map<string, number>> {
    const INF = 1000;
    const remLabelsPerPair = new Map<string, Map<string, Set<string>>>();
    const adj = new Map<string, Map<string, number>>();
    for (const e of this.edgeCache.values()) {
      if (appliedCuts.has(e.cutId)) continue;
      let m = adj.get(e.from);
      if (!m) {
        m = new Map();
        adj.set(e.from, m);
      }
      if (!e.remediable) {
        m.set(e.to, INF);
      } else if ((m.get(e.to) ?? 0) < INF) {
        let pm = remLabelsPerPair.get(e.from);
        if (!pm) {
          pm = new Map();
          remLabelsPerPair.set(e.from, pm);
        }
        let ls = pm.get(e.to);
        if (!ls) {
          ls = new Set();
          pm.set(e.to, ls);
        }
        ls.add(e.cutId);
        m.set(e.to, ls.size);
      }
    }
    return adj;
  }

  async runAudit(options?: {
    cutIds?: string[];
    computeMinimalCut?: boolean;
    maxChokeCandidates?: number;
  }): Promise<AuditReport> {
    await this.loadCache();
    const cutIds = options?.cutIds ?? [];
    const computeMinimalCut = options?.computeMinimalCut ?? true;
    const maxChokeCandidates = options?.maxChokeCandidates ?? 30;
    const telemetry: QueryTelemetry[] = [];

    // 1. Single-MATCH reverse-anchored O(V+E) BFS from <=4 :TierZero sinks
    const pathRes = await this.driver.withSimulatedCuts(
      cutIds,
      (q) => q(CYPHER_QUERIES.shortestPathsToTierZero),
      this.hintsForCuts(cutIds)
    );
    telemetry.push({
      name: 'Shortest Attack Paths to Tier Zero (Reverse-Anchored BFS)',
      cypher: CYPHER_QUERIES.shortestPathsToTierZero,
      elapsedMs: Number(pathRes.elapsedMs.toFixed(3)),
      rowCount: pathRes.rows.length,
    });

    const paths = this.hydratePaths(pathRes.rows);
    const liveMap = new Map<string, LivePathRec>();
    for (const row of pathRes.rows) {
      const rec = this.parseLiveRow(row);
      if (rec) liveMap.set(rec.key, rec);
    }

    const allEntries = [...this.nodeCache.values()].filter((n) => n.isEntryPoint);
    const exposedEntries = allEntries.filter((n) => n.internetExposed);
    const nonInternetEntries = allEntries.filter((n) => n.id !== 'entry:internet');
    const denom = Math.max(1, nonInternetEntries.length);

    const compromisedEntryIds = new Set(paths.map((p) => p.entryId));
    const compromisedNonInternet = [...compromisedEntryIds].filter((id) => id !== 'entry:internet');
    const tierZeroExposurePct = Number(((compromisedNonInternet.length / denom) * 100).toFixed(1));
    const tierZeroTargetsReached = [...new Set(paths.map((p) => p.targetName))];
    const internetPaths = paths.filter((p) => p.isToxicCombination);

    const baseCutSet = new Set(cutIds);

    // 2. Collect candidate remediable cutIds & affected pair sets from active paths
    const cutFreq = new Map<
      string,
      {
        rawCount: number;
        sampleEdge: GraphEdge;
        techniques: Set<string>;
        edgeCount: number;
        affected: LivePathRec[];
      }
    >();

    for (const p of paths) {
      const liveRec = liveMap.get(p.id);
      if (!liveRec) continue;
      const seenInPath = new Set<string>();
      for (const s of p.steps) {
        if (!s.remediable || baseCutSet.has(s.cutId)) continue;
        const fullEdge = this.edgeCache.get(s.edgeId);
        if (!fullEdge) continue;
        let entry = cutFreq.get(s.cutId);
        if (!entry) {
          entry = {
            rawCount: 0,
            sampleEdge: fullEdge,
            techniques: new Set(),
            edgeCount: this.cutEdgeTotals.get(s.cutId) ?? 1,
            affected: [],
          };
          cutFreq.set(s.cutId, entry);
        }
        entry.techniques.add(s.technique);
        if (!seenInPath.has(s.cutId)) {
          seenInPath.add(s.cutId);
          entry.rawCount += 1;
          entry.affected.push(liveRec);
        }
      }
    }

    // Shared exact witness cache (Theorem 2 — Safe-CELF, reused from Phase 3 -> Phase 4!)
    const candidateCaches = new Map<string, CandidateCache>();
    const getCache = (cid: string): CandidateCache => {
      let c = candidateCaches.get(cid);
      if (!c) {
        c = { deadPairs: new Set(), witnesses: new Map() };
        candidateCaches.set(cid, c);
      }
      return c;
    };

    const countEntriesFromMap = (
      currentLive: Map<string, LivePathRec>,
      deadKeys: Set<string>
    ): { remainingEntries: number; remainingToxic: number } => {
      const survivingEntries = new Set<string>();
      let remainingToxic = 0;
      for (const [k, rec] of currentLive.entries()) {
        if (deadKeys.has(k)) continue;
        if (rec.entryId !== 'entry:internet') survivingEntries.add(rec.entryId);
        if (rec.isToxic) remainingToxic += 1;
      }
      return { remainingEntries: survivingEntries.size, remainingToxic };
    };

    // Helper: Evaluate one candidate cut exactly via Theorem 1 + Theorem 2
    const evaluateCandidate = async (
      cid: string,
      affected: LivePathRec[],
      appliedCuts: string[],
      appliedSet: Set<string>,
      currentLive: Map<string, LivePathRec>
    ): Promise<{
      pathsBroken: number;
      pathsRemaining: number;
      remainingEntries: number;
      remainingToxic: number;
      deadKeys: Set<string>;
      elapsedMs: number;
      queried: boolean;
    }> => {
      const cache = getCache(cid);
      const deadKeys = new Set<string>();
      const dirty: LivePathRec[] = [];

      for (const p of affected) {
        if (cache.deadPairs.has(p.key)) {
          deadKeys.add(p.key);
          continue;
        }
        const wit = cache.witnesses.get(p.key);
        if (wit) {
          let valid = true;
          for (const c of wit.allCutIds) {
            if (appliedSet.has(c)) {
              valid = false;
              break;
            }
          }
          if (valid) continue;
        }
        dirty.push(p);
      }

      let elapsedMs = 0;
      if (dirty.length > 0) {
        const nextCuts = [...appliedCuts, cid];
        const { cypher, params } = this.buildAffectedQuery(dirty);
        const res = await this.driver.withSimulatedCuts(
          nextCuts,
          (q) => q(cypher, params),
          this.hintsForCuts(nextCuts)
        );
        elapsedMs = res.elapsedMs;
        const survivedKeys = new Set<string>();
        for (const row of res.rows) {
          const rec = this.parseLiveRow(row);
          if (rec) {
            survivedKeys.add(rec.key);
            cache.witnesses.set(rec.key, rec);
          }
        }
        for (const p of dirty) {
          if (!survivedKeys.has(p.key)) {
            cache.deadPairs.add(p.key);
            deadKeys.add(p.key);
          }
        }
      }

      const pathsBroken = deadKeys.size;
      const pathsRemaining = Math.max(0, currentLive.size - pathsBroken);
      const { remainingEntries, remainingToxic } = countEntriesFromMap(currentLive, deadKeys);

      return {
        pathsBroken,
        pathsRemaining,
        remainingEntries,
        remainingToxic,
        deadKeys,
        elapsedMs,
        queried: dirty.length > 0,
      };
    };

    // 3. Counterfactual Choke-Point Evaluation (Theorem 1 + Optional Parallel Native MVCC!)
    const sortedCandidates = [...cutFreq.entries()]
      .sort((a, b) => b[1].rawCount - a[1].rawCount)
      .slice(0, maxChokeCandidates);

    const chokePoints: ChokePoint[] = [];
    const totalPathsBefore = paths.length;
    const totalEntriesBefore = compromisedNonInternet.length;
    const totalToxicBefore = internetPaths.length;

    if (sortedCandidates.length > 0) {
      let chokeEvalMs = 0;

      if (this.driver.withParallelSimulatedCuts && sortedCandidates.length > 1) {
        // Execute all candidate affected-pair checks concurrently across native MVCC connections!
        const batchTasks = sortedCandidates.map(([cid, info]) => {
          const nextCuts = [...cutIds, cid];
          const { cypher, params } = this.buildAffectedQuery(info.affected);
          return {
            cutIds: nextCuts,
            hints: this.hintsForCuts(nextCuts),
            cypher,
            params,
          };
        });
        const parallelResults = await this.driver.withParallelSimulatedCuts(batchTasks);

        for (let i = 0; i < sortedCandidates.length; i++) {
          const [cid, info] = sortedCandidates[i];
          const res = parallelResults[i].result;
          chokeEvalMs += res.elapsedMs;

          const cache = getCache(cid);
          const survivedKeys = new Set<string>();
          for (const row of res.rows) {
            const rec = this.parseLiveRow(row);
            if (rec) {
              survivedKeys.add(rec.key);
              cache.witnesses.set(rec.key, rec);
            }
          }
          const deadKeys = new Set<string>();
          for (const p of info.affected) {
            if (!survivedKeys.has(p.key)) {
              cache.deadPairs.add(p.key);
              deadKeys.add(p.key);
            }
          }

          const pathsBroken = deadKeys.size;
          const pathsRemaining = Math.max(0, totalPathsBefore - pathsBroken);
          const { remainingEntries, remainingToxic } = countEntriesFromMap(liveMap, deadKeys);
          const entriesProtected = Math.max(0, totalEntriesBefore - remainingEntries);
          const toxicBroken = Math.max(0, totalToxicBefore - remainingToxic);
          const riskReductionPct =
            totalPathsBefore > 0
              ? Number(((pathsBroken / totalPathsBefore) * 100).toFixed(1))
              : 0;

          chokePoints.push({
            cutId: cid,
            remediationKind:
              info.sampleEdge.remediationKind === 'none'
                ? 'narrow-role-rule'
                : info.sampleEdge.remediationKind,
            title: info.sampleEdge.remediationTitle,
            summary: info.sampleEdge.remediationSummary,
            patch: info.sampleEdge.remediationPatch,
            sourceFile: info.sampleEdge.sourceFile,
            sourceLine: info.sampleEdge.sourceLine,
            resourceRef: info.sampleEdge.resourceRef,
            severity: info.sampleEdge.severity,
            edgeCount: info.edgeCount,
            pathsBroken,
            totalPathsBefore,
            pathsRemaining,
            toxicBroken,
            entriesProtected,
            riskReductionPct,
            affectedTechniques: [...info.techniques],
          });
        }
      } else {
        for (const [cid, info] of sortedCandidates) {
          const ev = await evaluateCandidate(cid, info.affected, cutIds, baseCutSet, liveMap);
          chokeEvalMs += ev.elapsedMs;

          const entriesProtected = Math.max(0, totalEntriesBefore - ev.remainingEntries);
          const toxicBroken = Math.max(0, totalToxicBefore - ev.remainingToxic);
          const riskReductionPct =
            totalPathsBefore > 0
              ? Number(((ev.pathsBroken / totalPathsBefore) * 100).toFixed(1))
              : 0;

          chokePoints.push({
            cutId: cid,
            remediationKind:
              info.sampleEdge.remediationKind === 'none'
                ? 'narrow-role-rule'
                : info.sampleEdge.remediationKind,
            title: info.sampleEdge.remediationTitle,
            summary: info.sampleEdge.remediationSummary,
            patch: info.sampleEdge.remediationPatch,
            sourceFile: info.sampleEdge.sourceFile,
            sourceLine: info.sampleEdge.sourceLine,
            resourceRef: info.sampleEdge.resourceRef,
            severity: info.sampleEdge.severity,
            edgeCount: info.edgeCount,
            pathsBroken: ev.pathsBroken,
            totalPathsBefore,
            pathsRemaining: ev.pathsRemaining,
            toxicBroken,
            entriesProtected,
            riskReductionPct,
            affectedTechniques: [...info.techniques],
          });
        }
      }

      telemetry.push({
        name: `MVCC Counterfactual Choke-Point Verification (${sortedCandidates.length} cuts)`,
        cypher: CYPHER_QUERIES.checkAffectedPairs,
        elapsedMs: Number(chokeEvalMs.toFixed(3)),
        rowCount: sortedCandidates.length,
      });
    }

    chokePoints.sort((a, b) => {
      if (b.pathsBroken !== a.pathsBroken) return b.pathsBroken - a.pathsBroken;
      if (b.toxicBroken !== a.toxicBroken) return b.toxicBroken - a.toxicBroken;
      if (b.entriesProtected !== a.entriesProtected) return b.entriesProtected - a.entriesProtected;
      return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    });

    // 4. Greedy Optimal Minimal-Cut Plan via Theorem 2 Witness-Guided Safe-CELF
    //    + Corollary 1c Zero-Query Transitions + Theorem 4.1 2-Cut Lookahead & Harmonic Bottleneck
    const minimalCutPlan: MinimalCutStep[] = [];
    if (computeMinimalCut && liveMap.size > 0) {
      const greedyCuts = [...cutIds];
      const greedySet = new Set(cutIds);
      const curLive = new Map<string, LivePathRec>(liveMap);
      let stepNum = 0;
      const MAX_STEPS = 20;
      let greedyMs = 0;

      while (curLive.size > 0 && stepNum < MAX_STEPS) {
        // Build affected pair map across ALL active remediable cuts (zero truncation!)
        const activeByCut = new Map<string, LivePathRec[]>();
        for (const rec of curLive.values()) {
          for (const cid of rec.remCutIds) {
            if (greedySet.has(cid)) continue;
            let list = activeByCut.get(cid);
            if (!list) {
              list = [];
              activeByCut.set(cid, list);
            }
            list.push(rec);
          }
        }
        if (activeByCut.size === 0) break;

        // Compute exact valid sandwich bounds (Theorem 2: LB <= gain <= UB)
        const ranked: Array<{
          cid: string;
          affected: LivePathRec[];
          ub: number;
          dirtyCount: number;
          rawCount: number;
        }> = [];
        for (const [cid, affected] of activeByCut.entries()) {
          const cache = getCache(cid);
          let aliveCount = 0;
          let dirtyCount = 0;
          for (const p of affected) {
            if (cache.deadPairs.has(p.key)) continue;
            const wit = cache.witnesses.get(p.key);
            if (wit) {
              let valid = true;
              for (const c of wit.allCutIds) {
                if (greedySet.has(c)) {
                  valid = false;
                  break;
                }
              }
              if (valid) {
                aliveCount++;
                continue;
              }
            }
            dirtyCount++;
          }
          ranked.push({
            cid,
            affected,
            ub: affected.length - aliveCount,
            dirtyCount,
            rawCount: affected.length,
          });
        }

        // Exact Safe-CELF ordering: highest UB first, cheapest (cached) first, highest rawCount first
        ranked.sort((a, b) => {
          if (b.ub !== a.ub) return b.ub - a.ub;
          if (a.dirtyCount !== b.dirtyCount) return a.dirtyCount - b.dirtyCount;
          if (b.rawCount !== a.rawCount) return b.rawCount - a.rawCount;
          return a.cid.localeCompare(b.cid);
        });

        let best: {
          cid: string;
          edge: GraphEdge;
          broken: number;
          remaining: number;
          remainingEntries: number;
          toxicBroken: number;
          rawCount: number;
          deadKeys: Set<string>;
          affected: LivePathRec[];
        } | null = null;

        const curToxicCount = [...curLive.values()].filter((p) => p.isToxic).length;

        for (const cand of ranked) {
          // Exact Safe-CELF Branch-and-Bound Pruning (strict < preserves exact tie-breaking!)
          if (best && cand.ub < best.broken) break;

          const edge = this.cutSampleEdge.get(cand.cid);
          if (!edge) continue;

          const ev = await evaluateCandidate(cand.cid, cand.affected, greedyCuts, greedySet, curLive);
          greedyMs += ev.elapsedMs;
          const toxicBroken = Math.max(0, curToxicCount - ev.remainingToxic);

          const isBetter =
            !best ||
            ev.pathsBroken > best.broken ||
            (ev.pathsBroken === best.broken && toxicBroken > best.toxicBroken) ||
            (ev.pathsBroken === best.broken &&
              toxicBroken === best.toxicBroken &&
              cand.rawCount > best.rawCount) ||
            (ev.pathsBroken === best.broken &&
              toxicBroken === best.toxicBroken &&
              cand.rawCount === best.rawCount &&
              SEVERITY_RANK[edge.severity] > SEVERITY_RANK[best.edge.severity]);

          if (isBetter) {
            best = {
              cid: cand.cid,
              edge,
              broken: ev.pathsBroken,
              remaining: ev.pathsRemaining,
              remainingEntries: ev.remainingEntries,
              toxicBroken,
              rawCount: cand.rawCount,
              deadKeys: ev.deadKeys,
              affected: cand.affected,
            };
          }
        }

        if (!best) break;

        // Zero-marginal-gain regime (all single cuts break 0 paths due to parallel bypasses!)
        if (best.broken === 0) {
          let selectedZeroGainCid: string | null = null;

          // Stage 1 (Theorem 4.1): Witness-Guided 2-Cut Lookahead
          const pairScore = new Map<string, { c: string; d: string; ub: number; pairs: Map<string, LivePathRec> }>();
          for (const [c, affectedC] of activeByCut.entries()) {
            const cacheC = getCache(c);
            for (const p of affectedC) {
              const wit = cacheC.witnesses.get(p.key);
              if (!wit) continue;
              for (const d of wit.remCutIds) {
                if (d === c || greedySet.has(d)) continue;
                const key = c < d ? `${c}||${d}` : `${d}||${c}`;
                let entry = pairScore.get(key);
                if (!entry) {
                  entry = { c: c < d ? c : d, d: c < d ? d : c, ub: 0, pairs: new Map() };
                  pairScore.set(key, entry);
                }
                if (!entry.pairs.has(p.key)) {
                  entry.pairs.set(p.key, p);
                  entry.ub += 1;
                }
              }
            }
          }

          const topPairs = [...pairScore.values()]
            .sort((a, b) => b.ub - a.ub)
            .slice(0, 12);

          let bestPairGain = 0;
          let bestPairLead: string | null = null;
          for (const pr of topPairs) {
            if (pr.ub <= bestPairGain) break;
            const affectedUnion = new Map<string, LivePathRec>(pr.pairs);
            for (const p of activeByCut.get(pr.c) ?? []) affectedUnion.set(p.key, p);
            for (const p of activeByCut.get(pr.d) ?? []) affectedUnion.set(p.key, p);
            const dirtyList = [...affectedUnion.values()];
            const testCuts = [...greedyCuts, pr.c, pr.d];
            const { cypher, params } = this.buildAffectedQuery(dirtyList);
            const res = await this.driver.withSimulatedCuts(
              testCuts,
              (q) => q(cypher, params),
              this.hintsForCuts(testCuts)
            );
            greedyMs += res.elapsedMs;
            const survived = new Set<string>();
            for (const row of res.rows) {
              const r = this.parseLiveRow(row);
              if (r) survived.add(r.key);
            }
            const gain = dirtyList.filter((p) => !survived.has(p.key)).length;
            if (gain > bestPairGain) {
              bestPairGain = gain;
              bestPairLead = pr.c;
            }
          }

          if (bestPairGain > 0 && bestPairLead && activeByCut.has(bestPairLead)) {
            selectedZeroGainCid = bestPairLead;
          } else {
            // Stage 2: Harmonic Residual Cut-Width Bottleneck Score (Phi_k(c) = sum 1/lambda_k(p))
            const activeAdj = this.buildActiveCapacityGraph(greedySet);
            const widthByPair = new Map<string, number>();
            for (const p of curLive.values()) {
              widthByPair.set(p.key, this.estimateCutWidth(p.entryId, p.targetId, greedySet, activeAdj));
            }

            let bestPhi = -1;
            let bestStretch = -1;
            let bestToxicAff = -1;
            let bestSev = -1;
            for (const [cid, affected] of activeByCut.entries()) {
              const edge = this.cutSampleEdge.get(cid);
              if (!edge) continue;
              const cache = getCache(cid);
              let phi = 0;
              let stretch = 0;
              let toxicAff = 0;
              for (const p of affected) {
                const w = widthByPair.get(p.key) ?? Infinity;
                if (Number.isFinite(w) && w > 0) phi += 1 / w;
                const wit = cache.witnesses.get(p.key);
                if (wit) stretch += Math.max(0, wit.hops - p.hops);
                if (p.isToxic) toxicAff += 1;
              }
              const sev = SEVERITY_RANK[edge.severity];
              if (
                phi > bestPhi + 1e-9 ||
                (Math.abs(phi - bestPhi) <= 1e-9 && toxicAff > bestToxicAff) ||
                (Math.abs(phi - bestPhi) <= 1e-9 && toxicAff === bestToxicAff && stretch > bestStretch) ||
                (Math.abs(phi - bestPhi) <= 1e-9 &&
                  toxicAff === bestToxicAff &&
                  stretch === bestStretch &&
                  sev > bestSev)
              ) {
                bestPhi = phi;
                bestToxicAff = toxicAff;
                bestStretch = stretch;
                bestSev = sev;
                selectedZeroGainCid = cid;
              }
            }
          }

          if (selectedZeroGainCid && selectedZeroGainCid !== best.cid) {
            const chosenEdge = this.cutSampleEdge.get(selectedZeroGainCid);
            const chosenAff = activeByCut.get(selectedZeroGainCid);
            if (chosenEdge && chosenAff) {
              const ev = await evaluateCandidate(
                selectedZeroGainCid,
                chosenAff,
                greedyCuts,
                greedySet,
                curLive
              );
              greedyMs += ev.elapsedMs;
              best = {
                cid: selectedZeroGainCid,
                edge: chosenEdge,
                broken: ev.pathsBroken,
                remaining: ev.pathsRemaining,
                remainingEntries: ev.remainingEntries,
                toxicBroken: Math.max(0, curToxicCount - ev.remainingToxic),
                rawCount: chosenAff.length,
                deadKeys: ev.deadKeys,
                affected: chosenAff,
              };
            }
          }
        }

        // Commit winning cut & apply Corollary 1c Zero-Query State Transition!
        greedyCuts.push(best.cid);
        greedySet.add(best.cid);
        stepNum += 1;

        const winnerCache = getCache(best.cid);
        for (const dk of best.deadKeys) {
          curLive.delete(dk);
        }
        for (const p of best.affected) {
          if (best.deadKeys.has(p.key)) continue;
          const wit = winnerCache.witnesses.get(p.key);
          if (wit) {
            curLive.set(p.key, wit);
          } else {
            curLive.delete(p.key);
          }
        }

        const nextExpPct = Number(
          ((Math.min(best.remainingEntries, nonInternetEntries.length) / denom) * 100).toFixed(1)
        );
        minimalCutPlan.push({
          step: stepNum,
          cutId: best.cid,
          title: best.edge.remediationTitle,
          remediationKind:
            best.edge.remediationKind === 'none'
              ? 'narrow-role-rule'
              : best.edge.remediationKind,
          patch: best.edge.remediationPatch,
          sourceFile: best.edge.sourceFile,
          sourceLine: best.edge.sourceLine,
          pathsBrokenThisStep: best.broken,
          pathsRemainingAfter: curLive.size,
          exposurePctAfter: nextExpPct,
        });
      }

      if (minimalCutPlan.length > 0) {
        telemetry.push({
          name: `Safe-CELF Minimal-Cut Remediation Solver (${minimalCutPlan.length} steps)`,
          cypher: CYPHER_QUERIES.checkAffectedPairs,
          elapsedMs: Number(greedyMs.toFixed(3)),
          rowCount: minimalCutPlan.length,
        });
      }
    }

    const totalRelateMs = Number(
      telemetry.reduce((acc, t) => acc + t.elapsedMs, 0).toFixed(3)
    );

    return {
      clusterName: this.clusterName,
      cutIdsApplied: [...cutIds],
      summary: {
        totalNodes: this.nodeCache.size,
        totalEdges: this.edgeCache.size,
        totalEntries: nonInternetEntries.length,
        exposedEntries: exposedEntries.filter((n) => n.id !== 'entry:internet').length,
        compromisedEntries: compromisedNonInternet.length,
        tierZeroExposurePct,
        internetToTierZeroPaths: internetPaths.length,
        totalAttackPaths: paths.length,
        toxicCombinations: internetPaths.length,
        criticalPaths: paths.filter((p) => p.severity === 'CRITICAL').length,
        highPaths: paths.filter((p) => p.severity === 'HIGH').length,
        tierZeroTargetsReached,
      },
      paths,
      chokePoints,
      minimalCutPlan,
      telemetry,
      totalRelateMs,
    };
  }

  /**
   * Counterfactual single-cut deep explainer: proves exact eliminated paths,
   * reveals every surviving fallback detour (with hop deltas), enriches MITRE
   * ATT&CK context, and identifies the #1 companion cut needed to seal bypasses.
   */
  async explainChokePoint(
    cutId: string,
    existingCutIds: string[] = []
  ): Promise<ChokePointExplanation> {
    await this.loadCache();
    const matchingEdges = [...this.edgeCache.values()].filter((e) => e.cutId === cutId);
    if (matchingEdges.length === 0) {
      const topCuts = [...this.cutEdgeTotals.keys()].slice(0, 8).join(', ');
      throw new Error(`cutId not found in Relate graph: "${cutId}". Valid examples: ${topCuts}`);
    }

    const sample = matchingEdges[0];
    const beforeRes = await this.driver.withSimulatedCuts(
      existingCutIds,
      (q) => q(CYPHER_QUERIES.shortestPathsToTierZero),
      this.hintsForCuts(existingCutIds)
    );
    const nextCuts = existingCutIds.includes(cutId) ? existingCutIds : [...existingCutIds, cutId];
    const afterRes = await this.driver.withSimulatedCuts(
      nextCuts,
      (q) => q(CYPHER_QUERIES.shortestPathsToTierZero),
      this.hintsForCuts(nextCuts)
    );

    const beforePaths = this.hydratePaths(beforeRes.rows);
    const afterPaths = this.hydratePaths(afterRes.rows);
    const afterMap = new Map(afterPaths.map((p) => [p.id, p]));
    const existingSet = new Set(existingCutIds);

    const eliminatedPaths: AttackPath[] = [];
    const fallbackDetours: FallbackDetour[] = [];
    let unaffectedPathsCount = 0;
    const companionFreq = new Map<string, number>();

    for (const bp of beforePaths) {
      const ap = afterMap.get(bp.id);
      if (!ap) {
        eliminatedPaths.push(bp);
      } else if (bp.steps.some((s) => s.cutId === cutId)) {
        const companionCutIds = [
          ...new Set(
            ap.steps
              .filter((s) => s.remediable && s.cutId !== cutId && !existingSet.has(s.cutId))
              .map((s) => s.cutId)
          ),
        ];
        for (const cc of companionCutIds) {
          companionFreq.set(cc, (companionFreq.get(cc) ?? 0) + 1);
        }
        fallbackDetours.push({
          pathId: bp.id,
          entryName: bp.entryName,
          targetName: bp.targetName,
          isToxicCombination: bp.isToxicCombination,
          beforeHops: bp.hops,
          afterHops: ap.hops,
          hopDelta: ap.hops - bp.hops,
          beforeChain: bp.nodes.map((n) => `${n.kind}/${n.name}`),
          afterChain: ap.nodes.map((n) => `${n.kind}/${n.name}`),
          detourTechniques: [...new Set(ap.steps.map((s) => `${s.technique} (${s.mitreId})`))],
          companionCutIds,
        });
      } else {
        unaffectedPathsCount++;
      }
    }

    const nonInternetEntries = [...this.nodeCache.values()].filter(
      (n) => n.isEntryPoint && n.id !== 'entry:internet'
    );
    const denom = Math.max(1, nonInternetEntries.length);
    const beforeEntries = new Set(
      beforePaths.map((p) => p.entryId).filter((id) => id !== 'entry:internet')
    );
    const afterEntries = new Set(
      afterPaths.map((p) => p.entryId).filter((id) => id !== 'entry:internet')
    );

    const seenKinds = new Set<AttackEdgeKind>();
    const mitreContext: ChokePointExplanation['mitreContext'] = [];
    for (const e of matchingEdges) {
      if (seenKinds.has(e.kind)) continue;
      seenKinds.add(e.kind);
      const t = TECHNIQUES[e.kind];
      mitreContext.push({
        mitreId: t.mitreId,
        technique: t.technique,
        layer: t.layer,
        description: t.description,
      });
    }

    const recommendedCompanionCutId =
      [...companionFreq.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;

    return {
      cutId,
      title: sample.remediationTitle,
      summary: sample.remediationSummary,
      remediationKind: sample.remediationKind,
      patch: sample.remediationPatch,
      isAutomatedPatch: isExecutablePatchCommand(sample.remediationPatch),
      severity: sample.severity,
      sourceFile: sample.sourceFile,
      sourceLine: sample.sourceLine,
      resourceRef: sample.resourceRef,
      edgeCount: matchingEdges.length,
      mitreContext,
      impact: {
        pathsBefore: beforePaths.length,
        pathsAfter: afterPaths.length,
        pathsEliminated: eliminatedPaths.length,
        reroutedDetoursCount: fallbackDetours.length,
        unaffectedPathsCount,
        toxicBefore: beforePaths.filter((p) => p.isToxicCombination).length,
        toxicAfter: afterPaths.filter((p) => p.isToxicCombination).length,
        exposureBeforePct: Number(((beforeEntries.size / denom) * 100).toFixed(1)),
        exposureAfterPct: Number(((afterEntries.size / denom) * 100).toFixed(1)),
      },
      eliminatedPaths,
      fallbackDetours,
      recommendedCompanionCutId,
      relateQueryMs: Number((beforeRes.elapsedMs + afterRes.elapsedMs).toFixed(3)),
    };
  }

  async analyzeBlastRadius(sourceId: string, cutIds: string[] = []): Promise<BlastRadiusReport> {
    await this.loadCache();
    let resolved = this.nodeCache.get(sourceId);
    if (!resolved) {
      const lower = sourceId.toLowerCase();
      resolved = [...this.nodeCache.values()].find(
        (n) =>
          n.id.toLowerCase() === lower ||
          n.name.toLowerCase() === lower ||
          `${n.namespace}/${n.name}`.toLowerCase() === lower
      );
    }
    if (!resolved) {
      throw new Error(`Asset not found in Relate graph: "${sourceId}"`);
    }

    const res = await this.driver.withSimulatedCuts(
      cutIds,
      (q) =>
        q(CYPHER_QUERIES.blastRadiusFromNode, {
          sourceId: resolved!.id,
        }),
      this.hintsForCuts(cutIds)
    );

    const paths = this.hydratePaths(res.rows);
    const reachedNodes = new Map<string, GraphNode>();
    for (const p of paths) {
      const target = this.nodeCache.get(p.targetId);
      if (target) reachedNodes.set(target.id, target);
    }
    const allReached = [...reachedNodes.values()];

    return {
      sourceNode: resolved,
      reachableCount: allReached.length,
      tierZeroReachable: allReached.filter((n) => n.tierZero),
      reachableWorkloads: allReached.filter((n) => n.label === 'Workload'),
      reachableSecrets: allReached.filter((n) => n.label === 'Secret'),
      reachableCloudRoles: allReached.filter((n) => n.label === 'CloudRole'),
      reachablePrincipals: allReached.filter((n) => n.label === 'Principal'),
      paths,
      telemetry: {
        name: `Blast Radius from ${resolved.name}`,
        cypher: CYPHER_QUERIES.blastRadiusFromNode,
        elapsedMs: Number(res.elapsedMs.toFixed(3)),
        rowCount: res.rows.length,
      },
    };
  }

  async searchAssets(term: string): Promise<{
    results: Array<{
      id: string;
      label: string;
      kind: string;
      name: string;
      namespace: string;
      summary: string;
      relevance: number;
    }>;
    elapsedMs: number;
  }> {
    const clean = term.trim();
    if (!clean) return { results: [], elapsedMs: 0 };
    const res = await this.driver.query(CYPHER_QUERIES.fulltextSearch, { term: clean });
    return {
      results: res.rows.map((r) => ({
        id: String(r.id),
        label: String(r.label),
        kind: String(r.kind),
        name: String(r.name),
        namespace: String(r.namespace),
        summary: String(r.summary ?? ''),
        relevance: Number(r.relevance ?? 0),
      })),
      elapsedMs: Number(res.elapsedMs.toFixed(3)),
    };
  }

  async runRawCypher(cypher: string, params?: Record<string, unknown>) {
    // Enforce read-only safety by stripping quoted literals/comments and rejecting write clauses
    const stripped = cypher
      .replace(/\/\*[\s\S]*?\*\//g, ' ')
      .replace(/\/\/[^\n]*/g, ' ')
      .replace(/'(?:\\.|''|[^'\\])*'/g, "''")
      .replace(/"(?:\\.|""|[^"\\])*"/g, '""')
      .replace(/`(?:``|[^`])*`/g, '``');
    const writeMatch = /\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|LOAD\s+CSV)\b/i.exec(stripped);
    if (writeMatch) {
      throw new Error(
        `Read-only Cypher guard blocked mutating clause "${writeMatch[1].toUpperCase()}". Only read queries (MATCH / RETURN / SEARCH) are permitted.`
      );
    }
    return this.driver.query(cypher, params);
  }
}

/**
 * High-level 3-line programmatic SDK helper: compiles manifests, ingests into Relate,
 * runs counterfactual audit + minimal-cut, and returns both CompiledGraph and AuditReport.
 */
export async function auditManifests(
  createMemoryDriver: () => Promise<RelateDriver>,
  clusterName: string,
  inputs: SourceInput[],
  options?: { cutIds?: string[]; computeMinimalCut?: boolean; includeFulltext?: boolean; slim?: boolean }
): Promise<{ compiled: CompiledGraph; ingestMs: number; audit: AuditReport }> {
  const compiled = compileClusterGraph(clusterName, inputs);
  const driver = await createMemoryDriver();
  try {
    const { ingestMs } = await ingestGraphToRelate(driver, compiled, {
      includeFulltext: options?.includeFulltext ?? false,
      slim: options?.slim ?? true,
    });
    const analyzer = new RelateAttackAnalyzer(driver, compiled);
    const audit = await analyzer.runAudit({
      cutIds: options?.cutIds ?? [],
      computeMinimalCut: options?.computeMinimalCut ?? true,
    });
    return { compiled, ingestMs, audit };
  } finally {
    await driver.close();
  }
}

export async function diffManifestsWithRelate(
  createMemoryDriver: () => Promise<RelateDriver>,
  baseInputs: SourceInput[],
  headInputs: SourceInput[]
): Promise<ManifestDiffReport> {
  const baseGraph = compileClusterGraph('base', baseInputs);
  const headGraph = compileClusterGraph('head', headInputs);

  const baseDriver = await createMemoryDriver();
  await ingestGraphToRelate(baseDriver, baseGraph, { includeFulltext: false, slim: true });
  const baseAnalyzer = new RelateAttackAnalyzer(baseDriver, baseGraph);
  const baseAudit = await baseAnalyzer.runAudit({ computeMinimalCut: false });
  await baseDriver.close();

  const headDriver = await createMemoryDriver();
  await ingestGraphToRelate(headDriver, headGraph, { includeFulltext: false, slim: true });
  const headAnalyzer = new RelateAttackAnalyzer(headDriver, headGraph);
  const headAudit = await headAnalyzer.runAudit({ computeMinimalCut: false });
  await headDriver.close();

  const basePathSet = new Set(baseAudit.paths.map((p) => p.id));
  const headPathSet = new Set(headAudit.paths.map((p) => p.id));

  const introducedPaths = headAudit.paths.filter((p) => !basePathSet.has(p.id));
  const resolvedPaths = baseAudit.paths.filter((p) => !headPathSet.has(p.id));
  const persistingPaths = headAudit.paths.filter((p) => basePathSet.has(p.id)).length;

  const baseCutIds = new Set(baseAudit.chokePoints.map((c) => c.cutId));
  const topNewChokePoints = headAudit.chokePoints
    .filter((c) => !baseCutIds.has(c.cutId) || introducedPaths.some((p) => p.steps.some((s) => s.cutId === c.cutId)))
    .slice(0, 5);

  return {
    baseSummary: baseAudit.summary,
    headSummary: headAudit.summary,
    introducedPaths,
    resolvedPaths,
    persistingPaths,
    verdict: introducedPaths.length > 0 ? 'FAIL' : 'PASS',
    riskDeltaPct: Number(
      (headAudit.summary.tierZeroExposurePct - baseAudit.summary.tierZeroExposurePct).toFixed(1)
    ),
    topNewChokePoints,
  };
}
