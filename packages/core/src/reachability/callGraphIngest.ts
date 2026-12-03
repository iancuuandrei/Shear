import type {
  RelateDriver,
  SbomEdge,
  SbomNode,
  ServiceCallGraphSummary,
  SevenLayerReachabilityEntry,
  SevenLayerReachabilityReport,
} from '../model/types.js';
import { CYPHER_QUERIES } from '../cypher/queries.js';
import { VULN_SYMBOL_MAP } from './vulnSymbols.js';

export interface CallGraphBatchStatement {
  cypher: string;
  params?: Record<string, unknown>;
}

export interface SevenLayerQueryOptions {
  minEpss?: number;
  minCvss?: number;
  limit?: number;
  internetExposedOnly?: boolean;
  callGraphSummary?: ServiceCallGraphSummary;
}

const RS = '\x1e';
const US = '\x1f';

const READ_SBOM_META_QUERY = `
MATCH (m:SbomMeta)
RETURN
  m.totalFindings AS totalFindings,
  m.vexSuppressed AS vexSuppressed,
  coalesce(m.vulnTagged, false) AS vulnTagged
LIMIT 1`.trim();

function sanitizeCell(v: unknown): string {
  return String(v ?? '').replace(/[\x1e\x1f]/g, ' ');
}

function safeIntString(v: number | undefined): string {
  return typeof v === 'number' && Number.isFinite(v) ? String(Math.round(v)) : '0';
}

/**
 * Builds the ordered list of Plane-B Call-Graph Cypher batch statements (`:SbomEntity:CodeEntry`,
 * `:SbomEntity:CodeSymbol`, `:SbomEntity:CodeSymbol:RouteHandler`, `:EXPOSES_ROUTE`, `:HANDLES_VIA`,
 * `:CALLS`, `:CALLS_VULN_API`) so `ingestGraphToRelate(..., { includeSbom: true, includeCallGraph: true })`
 * can commit Plane A + Plane B + Call-Graph in ONE single transaction.
 *
 * Planner Law Compliance (W3-3, W3-4, W3-5):
 * - Strictly Plane B (`:SbomEntity` ONLY — ZERO `:Asset` labels, ZERO `:ATTACK` edges, ZERO new indexes;
 *   reuses `sbom_id_idx` on `(:SbomEntity(id))`).
 * - Static label split (`:CodeSymbol` vs `:CodeSymbol:RouteHandler`) with zero dynamic `SET n:$(...)`.
 * - Adaptive `chunkSize` (default `5000` for WASM safety; Native callers pass `20000` via `preferredChunkSize`).
 */
export function buildCallGraphIngestStatements(
  callGraph: ServiceCallGraphSummary,
  chunkSize = 5000
): CallGraphBatchStatement[] {
  if (!callGraph || (callGraph.nodes.length === 0 && callGraph.edges.length === 0)) {
    return [];
  }

  const nodeChunk = Math.max(500, Math.round(chunkSize));
  const edgeChunk = Math.max(1000, Math.round(chunkSize));
  const batch: CallGraphBatchStatement[] = [];

  // 1. Partition call-graph nodes into lean static-label Plane-B buckets
  const routeNodes: SbomNode[] = [];
  const routeHandlerNodes: SbomNode[] = [];
  const plainSymbolNodes: SbomNode[] = [];

  for (const n of callGraph.nodes) {
    if (n.label === 'CodeEntry') {
      routeNodes.push(n);
    } else if (n.label === 'CodeSymbol') {
      if (n.isRouteHandler) {
        routeHandlerNodes.push(n);
      } else {
        plainSymbolNodes.push(n);
      }
    }
  }

  for (let i = 0; i < routeNodes.length; i += nodeChunk) {
    const slice = routeNodes.slice(i, i + nodeChunk);
    const blob = slice
      .map((n) =>
        [
          sanitizeCell(n.id),
          sanitizeCell(n.name),
          sanitizeCell(n.method ?? 'ALL'),
          sanitizeCell(n.routePath ?? '/'),
          sanitizeCell(n.filePath ?? ''),
          safeIntString(n.line),
          sanitizeCell(n.language ?? ''),
          sanitizeCell(n.workloadId ?? ''),
        ].join(US)
      )
      .join(RS);
    batch.push({ cypher: CYPHER_QUERIES.ingestCallGraphRouteBlob, params: { blob, rs: RS, us: US } });
  }

  for (let i = 0; i < plainSymbolNodes.length; i += nodeChunk) {
    const slice = plainSymbolNodes.slice(i, i + nodeChunk);
    const blob = slice
      .map((n) =>
        [
          sanitizeCell(n.id),
          sanitizeCell(n.name),
          sanitizeCell(n.filePath ?? ''),
          safeIntString(n.line),
          sanitizeCell(n.language ?? ''),
          sanitizeCell(n.workloadId ?? ''),
        ].join(US)
      )
      .join(RS);
    batch.push({ cypher: CYPHER_QUERIES.ingestCallGraphSymbolBlob, params: { blob, rs: RS, us: US } });
  }

  for (let i = 0; i < routeHandlerNodes.length; i += nodeChunk) {
    const slice = routeHandlerNodes.slice(i, i + nodeChunk);
    const blob = slice
      .map((n) =>
        [
          sanitizeCell(n.id),
          sanitizeCell(n.name),
          sanitizeCell(n.filePath ?? ''),
          safeIntString(n.line),
          sanitizeCell(n.language ?? ''),
          sanitizeCell(n.workloadId ?? ''),
        ].join(US)
      )
      .join(RS);
    batch.push({ cypher: CYPHER_QUERIES.ingestCallGraphRouteHandlerBlob, params: { blob, rs: RS, us: US } });
  }

  // 2. Partition call-graph edges by relationship type
  const exposesRoute: SbomEdge[] = [];
  const handlesVia: SbomEdge[] = [];
  const calls: SbomEdge[] = [];
  const callsVulnApi: SbomEdge[] = [];

  for (const e of callGraph.edges) {
    switch (e.type) {
      case 'EXPOSES_ROUTE':
        exposesRoute.push(e);
        break;
      case 'HANDLES_VIA':
        handlesVia.push(e);
        break;
      case 'CALLS':
        calls.push(e);
        break;
      case 'CALLS_VULN_API':
        callsVulnApi.push(e);
        break;
    }
  }

  for (let i = 0; i < exposesRoute.length; i += edgeChunk) {
    const slice = exposesRoute.slice(i, i + edgeChunk);
    const blob = slice
      .map((e) => [sanitizeCell(e.from), sanitizeCell(e.to)].join(US))
      .join(RS);
    batch.push({ cypher: CYPHER_QUERIES.ingestCallGraphExposesRouteBlob, params: { blob, rs: RS, us: US } });
  }

  for (let i = 0; i < handlesVia.length; i += edgeChunk) {
    const slice = handlesVia.slice(i, i + edgeChunk);
    const blob = slice
      .map((e) => [sanitizeCell(e.from), sanitizeCell(e.to)].join(US))
      .join(RS);
    batch.push({ cypher: CYPHER_QUERIES.ingestCallGraphHandlesViaBlob, params: { blob, rs: RS, us: US } });
  }

  for (let i = 0; i < calls.length; i += edgeChunk) {
    const slice = calls.slice(i, i + edgeChunk);
    const blob = slice
      .map((e) =>
        [
          sanitizeCell(e.from),
          sanitizeCell(e.to),
          sanitizeCell(e.filePath ?? ''),
          safeIntString(e.line),
        ].join(US)
      )
      .join(RS);
    batch.push({ cypher: CYPHER_QUERIES.ingestCallGraphCallsBlob, params: { blob, rs: RS, us: US } });
  }

  for (let i = 0; i < callsVulnApi.length; i += edgeChunk) {
    const slice = callsVulnApi.slice(i, i + edgeChunk);
    const blob = slice
      .map((e) =>
        [
          sanitizeCell(e.from),
          sanitizeCell(e.to),
          sanitizeCell(e.pkgId ?? ''),
          sanitizeCell(e.workloadId ?? ''),
          sanitizeCell(e.moduleName ?? ''),
          sanitizeCell(e.callExpr ?? ''),
          sanitizeCell(e.filePath ?? ''),
          safeIntString(e.line),
          sanitizeCell(e.confidence ?? 'HIGH'),
          sanitizeCell(e.invocationModel ?? 'DIRECT_SYMBOL'),
        ].join(US)
      )
      .join(RS);
    batch.push({ cypher: CYPHER_QUERIES.ingestCallGraphVulnApiBlob, params: { blob, rs: RS, us: US } });
  }

  return batch;
}

/**
 * Bulk-ingests Plane-B call-graph nodes and edges into Relate strictly under `:SbomEntity`
 * reusing the existing `sbom_id_idx` range index.
 */
export async function ingestCallGraphPlane(
  driver: RelateDriver,
  callGraph: ServiceCallGraphSummary,
  chunkSize?: number
): Promise<{ ingestMs: number; nodesWritten: number; edgesWritten: number }> {
  const start = performance.now();
  if (!callGraph || (callGraph.nodes.length === 0 && callGraph.edges.length === 0)) {
    return { ingestMs: 0, nodesWritten: 0, edgesWritten: 0 };
  }

  await driver.query(CYPHER_QUERIES.createSbomIdIndex);

  const resolvedChunk = chunkSize ?? driver.preferredChunkSize ?? 5000;
  const batch = buildCallGraphIngestStatements(callGraph, resolvedChunk);
  if (batch.length > 0) {
    await driver.executeBatch(batch);
  }

  return {
    ingestMs: Number((performance.now() - start).toFixed(2)),
    nodesWritten: callGraph.nodes.length,
    edgesWritten: callGraph.edges.length,
  };
}

/**
 * Executes the live-verified, 0-notification, 0-CartesianProduct Call-Graph-First 7-Layer
 * Cypher 25 query (`:TierZero <-[:ATTACK]- :Workload -[:EXPOSES_ROUTE]-> route -[:HANDLES_VIA]->
 * entryFn -[:CALLS]->{0,10} caller -[:CALLS_VULN_API]-> cve`, verified via O(1) `sbom_id_idx` seek
 * on `(pkg:SbomEntity {id: va.pkgId})-[aff:AFFECTED_BY]->(cve)` and `RUNS_IMAGE->CONTAINS_PKG`)
 * strictly obeying Laws W3-1 & W3-2 across both Native `@relate/relate@1.5.0` and `@relate/relate-wasm@1.5.0`.
 */
export async function querySevenLayerReachability(
  driver: RelateDriver,
  options?: SevenLayerQueryOptions
): Promise<SevenLayerReachabilityReport> {
  const minEpss = options?.minEpss ?? 0.0;
  const minCvss = options?.minCvss ?? 0.0;
  const limit = options?.limit ?? 200;
  const internetExposedOnly = options?.internetExposedOnly ?? false;
  const summary = options?.callGraphSummary;

  let elapsedMs = 0;
  let totalRawFindings = 0;

  // 1. O(1) :SbomMeta lookup (<0.1 ms), graceful fallback for legacy stores
  const metaRes = await driver.query(READ_SBOM_META_QUERY);
  elapsedMs += metaRes.elapsedMs;
  if (metaRes.rows.length > 0) {
    totalRawFindings = Number(metaRes.rows[0].totalFindings ?? 0);
  } else {
    const fallbackRes = await driver.query(CYPHER_QUERIES.querySbomTotalFindings);
    elapsedMs += fallbackRes.elapsedMs;
    totalRawFindings = Number(fallbackRes.rows[0]?.totalFindings ?? 0);
  }

  // 2. Execute the 0-notification Call-Graph-First 7-Layer Cypher 25 query
  let cypher: string = CYPHER_QUERIES.querySevenLayerReachability;
  if (internetExposedOnly) {
    cypher = cypher.replace(
      'WHERE EXISTS { (wl)-[:EXPOSES_ROUTE]->() }',
      'WHERE EXISTS { (wl)-[:EXPOSES_ROUTE]->() }\n  AND (wl.internetExposed = true OR EXISTS { (:ExposureGate)-[:ATTACK]->(wl) })'
    );
  }

  const res = await driver.query(cypher, { minEpss, minCvss, limit });
  elapsedMs += res.elapsedMs;

  const isReverseCallPattern = cypher.includes('<-[:CALLS]-');
  const entries: SevenLayerReachabilityEntry[] = [];
  const uniqueProvenKeys = new Set<string>();

  for (const row of res.rows) {
    const cveId = String(row.cveId ?? '').toUpperCase();
    const workloadId = String(row.workloadId ?? '');
    const targetId = String(row.targetId ?? '');
    // Forward `pCall` `(entryFn)-[:CALLS]->{0,10}(caller)` is already `[entryFn, ..., caller]`!
    const rawCallChain = Array.isArray(row.callChain)
      ? (row.callChain as unknown[]).filter((x) => x !== null && x !== undefined).map(String)
      : [];
    const callChain =
      isReverseCallPattern && rawCallChain.length > 1 ? [...rawCallChain].reverse() : rawCallChain;

    const rule = VULN_SYMBOL_MAP.get(cveId);
    const summaryInfo = summary?.reachabilityByWorkloadCve[`${workloadId}|${cveId}`];
    const codeRefactorPatch = summaryInfo?.codeRefactorPatch ?? rule?.codeRefactorPatch;
    const codeRefactorCutId = codeRefactorPatch ? `code-refactor:${cveId}:${workloadId}` : undefined;
    const resolvedCoverageState = summaryInfo?.coverageState ?? summary?.coverageByWorkload?.[workloadId];

    const entry: SevenLayerReachabilityEntry = {
      cveId,
      inKev: Boolean(row.inKev),
      epss: Number(row.epss ?? 0),
      cvss: Number(row.cvss ?? 0),
      purl: String(row.purl ?? ''),
      packageName: String(row.packageName ?? ''),
      workloadId,
      targetId,
      codeReachable: 'CALL_GRAPH_PROVEN',
      ...(summaryInfo?.evidenceQuality ? { evidenceQuality: summaryInfo.evidenceQuality } : {}),
      ...(resolvedCoverageState ? { coverageState: resolvedCoverageState } : {}),
      ...(summaryInfo?.evidenceSource ? { evidenceSource: summaryInfo.evidenceSource } : {}),
      routeMethod: row.routeMethod != null ? String(row.routeMethod) : undefined,
      routePath: row.routePath != null ? String(row.routePath) : undefined,
      routeFile: row.routeFile != null ? String(row.routeFile) : undefined,
      routeLine: row.routeLine != null ? Number(row.routeLine) : undefined,
      callChain,
      vulnCallExpr: row.vulnCallExpr != null ? String(row.vulnCallExpr) : undefined,
      vulnCallFile: row.vulnCallFile != null ? String(row.vulnCallFile) : undefined,
      vulnCallLine: row.vulnCallLine != null ? Number(row.vulnCallLine) : undefined,
      hopsToTierZero: Number(row.hopsToTierZero ?? 0),
      codeRefactorCutId,
      codeRefactorPatch,
    };

    entries.push(entry);
    uniqueProvenKeys.add(`${workloadId}|${entry.purl}|${cveId}`);
  }

  // Compute stage-3 funnel breakdown from optional callGraphSummary + proven graph results
  let uncertainDynamicCount = 0;
  let packageImportedOnlyCount = 0;
  let unreachableDeadCodeCount = 0;
  if (summary) {
    for (const info of Object.values(summary.reachabilityByWorkloadCve)) {
      if (info.state === 'UNCERTAIN_DYNAMIC') uncertainDynamicCount++;
      else if (info.state === 'PACKAGE_IMPORTED') packageImportedOnlyCount++;
      else if (info.state === 'UNREACHABLE_DEAD_CODE') unreachableDeadCodeCount++;
    }
  }
  const autoVexSuppressedCount = summary?.autoVexAssertions.length ?? 0;
  const autoVexBlockedByPartialCoverageCount = summary?.vexSuppressionsBlockedByCoverage ?? 0;
  const callGraphProvenCount = uniqueProvenKeys.size;
  const clusterReachableCount = Math.max(
    callGraphProvenCount,
    callGraphProvenCount + uncertainDynamicCount + packageImportedOnlyCount + unreachableDeadCodeCount
  );
  const effectiveTotal = Math.max(totalRawFindings, clusterReachableCount);
  const alertReductionPct =
    effectiveTotal > 0
      ? Number((((effectiveTotal - Math.min(effectiveTotal, callGraphProvenCount)) / effectiveTotal) * 100).toFixed(1))
      : 0;

  return {
    totalRawFindings: effectiveTotal,
    clusterReachableCount,
    callGraphProvenCount,
    ...(summary
      ? {
          uncertainDynamicCount,
          autoVexBlockedByPartialCoverageCount,
        }
      : {}),
    packageImportedOnlyCount,
    unreachableDeadCodeCount,
    autoVexSuppressedCount,
    alertReductionPct,
    entries,
    relateQueryMs: Number(elapsedMs.toFixed(3)),
  };
}
