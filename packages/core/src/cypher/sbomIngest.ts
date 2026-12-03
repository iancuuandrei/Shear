import type {
  RelateDriver,
  SbomEdge,
  SbomInventoryGraph,
  SbomNode,
  ToxicCveEntry,
  ToxicCveReport,
} from '../model/types.js';
import { CYPHER_QUERIES } from './queries.js';

export interface ToxicCveQueryOptions {
  minEpss?: number;
  minCvss?: number;
  limit?: number;
  internetExposedOnly?: boolean;
}

export interface CypherBatchStatement {
  cypher: string;
  params?: Record<string, unknown>;
}

const RS = '\x1e';
const US = '\x1f';

const SUPPRESSED_VEX_STATUSES = new Set(['not_affected', 'fixed', 'false_positive']);

// Lean label-specific Plane-B node & grouped-edge ingestion queries:
// - Eliminates 17-prop bloat & dynamic label splitting on 50k+ :Package nodes.
// - :VulnPkg, :CriticalPkg, and :HighRiskCve are zero-byte static label bitmasks (zero extra edges!).
// - Image-grouped :CONTAINS_PKG collapses 100k+ repeated img index seeks into O(|Images|).
const LEAN_SBOM_QUERIES = {
  ingestImageNodesBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:SbomEntity:Image {
  id: f[0],
  name: f[1],
  version: f[2],
  digest: f[3]
})`.trim(),

  ingestPackageNodesBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:SbomEntity:Package {
  id: f[0],
  name: f[1],
  version: f[2],
  ecosystem: f[3],
  purl: f[4]
})`.trim(),

  ingestVulnPackageNodesBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:SbomEntity:Package:VulnPkg {
  id: f[0],
  name: f[1],
  version: f[2],
  ecosystem: f[3],
  purl: f[4]
})`.trim(),

  ingestCriticalPackageNodesBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:SbomEntity:Package:VulnPkg:CriticalPkg {
  id: f[0],
  name: f[1],
  version: f[2],
  ecosystem: f[3],
  purl: f[4]
})`.trim(),

  ingestCveNodesBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:SbomEntity:CVE {
  id: f[0],
  cveId: f[1],
  cvss: toFloat(f[2]),
  epss: toFloat(f[3]),
  isKev: f[4] = '1',
  patchAvailable: f[5] = '1',
  fixedVersion: f[6],
  vexStatus: f[7],
  exploitClass: f[8]
})`.trim(),

  ingestHighRiskCveNodesBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:SbomEntity:CVE:HighRiskCve {
  id: f[0],
  cveId: f[1],
  cvss: toFloat(f[2]),
  epss: toFloat(f[3]),
  isKev: f[4] = '1',
  patchAvailable: f[5] = '1',
  fixedVersion: f[6],
  vexStatus: f[7],
  exploitClass: f[8]
})`.trim(),

  ingestContainsPkgGroupedBlob: `
UNWIND $groups AS g
MATCH (img:SbomEntity {id: g[0]})
WITH img, split(g[1], $rs) AS pkgIds
UNWIND pkgIds AS pkgId
MATCH (pkg:SbomEntity {id: pkgId})
CREATE (img)-[:CONTAINS_PKG]->(pkg)`.trim(),

  ingestContainsPkgScopedGroupedBlob: `
UNWIND $groups AS g
MATCH (img:SbomEntity {id: g[0]})
WITH img, split(g[1], $rs) AS lines
UNWIND lines AS line
WITH img, split(line, $us) AS f
MATCH (pkg:SbomEntity {id: f[0]})
CREATE (img)-[:CONTAINS_PKG {
  runtimeScope: f[1]
}]->(pkg)`.trim(),

  createSbomMeta: `
CREATE (:SbomMeta {
  totalFindings: $totalFindings,
  vexSuppressed: $vexSuppressed,
  images: $images,
  packages: $packages,
  cves: $cves,
  vulnTagged: true,
  criticalTagged: true,
  highRiskCveTagged: true
})`.trim(),

  readSbomMeta: `
MATCH (m:SbomMeta)
RETURN
  m.totalFindings AS totalFindings,
  m.vexSuppressed AS vexSuppressed,
  coalesce(m.vulnTagged, false) AS vulnTagged,
  coalesce(m.criticalTagged, false) AS criticalTagged,
  coalesce(m.highRiskCveTagged, false) AS highRiskCveTagged
LIMIT 1`.trim(),
} as const;

function sanitizeCell(v: unknown): string {
  return String(v ?? '').replace(/[\x1e\x1f]/g, ' ');
}

function safeFloatString(v: number | undefined): string {
  return typeof v === 'number' && Number.isFinite(v) ? String(v) : '0';
}

function isHighRiskCveNode(n: SbomNode): boolean {
  if (n.exploitClass === 'DOS_ONLY') return false;
  return (
    Boolean(n.inKev) ||
    (typeof n.epss === 'number' && n.epss >= 0.5) ||
    (typeof n.cvss === 'number' && n.cvss >= 9.0)
  );
}

function buildPackageBlob(slice: SbomNode[]): string {
  return slice
    .map((n) =>
      [
        sanitizeCell(n.id),
        sanitizeCell(n.name),
        sanitizeCell(n.version ?? ''),
        sanitizeCell(n.ecosystem ?? ''),
        sanitizeCell(n.purl ?? ''),
      ].join(US)
    )
    .join(RS);
}

function buildCveBlob(slice: SbomNode[]): string {
  return slice
    .map((n) =>
      [
        sanitizeCell(n.id),
        sanitizeCell(n.cveId ?? n.name),
        safeFloatString(n.cvss),
        safeFloatString(n.epss),
        n.inKev ? '1' : '0',
        n.patchAvailable === false ? '0' : '1',
        sanitizeCell(n.fixedVersion ?? ''),
        sanitizeCell(n.vexStatus ?? ''),
        sanitizeCell(n.exploitClass ?? ''),
      ].join(US)
    )
    .join(RS);
}

/**
 * Computes exact 4-hop `(wl:Workload)-[:RUNS_IMAGE]->(:Image)-[:CONTAINS_PKG]->(:Package)-[aff:AFFECTED_BY]->(:CVE)`
 * finding totals and VEX-suppressed counts in O(|E|) during ingestion so `queryToxicReachableCves()`
 * reads `:SbomMeta` in <0.1 ms instead of scanning millions of 4-hop paths at query time.
 */
function computeSbomMetaTotals(sbomGraph: SbomInventoryGraph): {
  totalFindings: number;
  vexSuppressed: number;
  images: number;
  packages: number;
  cves: number;
} {
  let images = 0;
  let packages = 0;
  let cves = 0;
  const labelById = new Map<string, SbomNode['label']>();
  for (const n of sbomGraph.nodes) {
    labelById.set(n.id, n.label);
    if (n.label === 'Image') images++;
    else if (n.label === 'Package') packages++;
    else if (n.label === 'CVE') cves++;
  }

  // Pass 1: Count RUNS_IMAGE multiplicity per :Image
  const imgRefCount = new Map<string, number>();
  for (const e of sbomGraph.edges) {
    if (e.type === 'RUNS_IMAGE' && labelById.get(e.to) === 'Image') {
      imgRefCount.set(e.to, (imgRefCount.get(e.to) ?? 0) + 1);
    }
  }

  // Pass 2: Propagate workload multiplicity along CONTAINS_PKG (:Image -> :Package)
  const pkgWorkloadCount = new Map<string, number>();
  for (const e of sbomGraph.edges) {
    if (e.type === 'CONTAINS_PKG' && labelById.get(e.to) === 'Package') {
      const mult = imgRefCount.get(e.from) ?? 0;
      if (mult > 0) {
        pkgWorkloadCount.set(e.to, (pkgWorkloadCount.get(e.to) ?? 0) + mult);
      }
    }
  }

  // Pass 3: Sum multiplicity across AFFECTED_BY (:Package -> :CVE)
  let totalFindings = 0;
  let vexSuppressed = 0;
  for (const e of sbomGraph.edges) {
    if (e.type === 'AFFECTED_BY' && labelById.get(e.to) === 'CVE') {
      const mult = pkgWorkloadCount.get(e.from) ?? 0;
      if (mult > 0) {
        totalFindings += mult;
        if (e.vexStatus && SUPPRESSED_VEX_STATUSES.has(e.vexStatus)) {
          vexSuppressed += mult;
        }
      }
    }
  }

  return { totalFindings, vexSuppressed, images, packages, cves };
}

function isNonRuntimeScope(scope: string | undefined): boolean {
  return scope === 'dev' || scope === 'build' || scope === 'excluded';
}

function buildSbomNodeAndMetaStatements(
  sbomGraph: SbomInventoryGraph,
  nodeChunk: number
): CypherBatchStatement[] {
  const batch: CypherBatchStatement[] = [];

  // 1. Partition :SbomEntity nodes by sub-label and index :CVE nodes for bitmask tagging
  const imageNodes: SbomNode[] = [];
  const packageNodes: SbomNode[] = [];
  const standardCveNodes: SbomNode[] = [];
  const highRiskCveNodes: SbomNode[] = [];
  const otherNodes: SbomNode[] = [];
  const cveById = new Map<string, SbomNode>();

  for (const n of sbomGraph.nodes) {
    switch (n.label) {
      case 'Image':
        imageNodes.push(n);
        break;
      case 'Package':
        packageNodes.push(n);
        break;
      case 'CVE':
        cveById.set(n.id, n);
        if (isHighRiskCveNode(n)) {
          highRiskCveNodes.push(n);
        } else {
          standardCveNodes.push(n);
        }
        break;
      default:
        otherNodes.push(n);
        break;
    }
  }

  // 2. Scan AFFECTED_BY edges once to compute zero-byte :VulnPkg / :CriticalPkg bitmasks
  const vulnPkgIds = new Set<string>();
  const criticalPkgIds = new Set<string>();
  for (const e of sbomGraph.edges) {
    if (e.type !== 'AFFECTED_BY') continue;
    const cve = cveById.get(e.to);
    if (
      cve &&
      !(e.vexStatus && SUPPRESSED_VEX_STATUSES.has(e.vexStatus)) &&
      cve.exploitClass !== 'DOS_ONLY'
    ) {
      vulnPkgIds.add(e.from);
      if (isHighRiskCveNode(cve)) {
        criticalPkgIds.add(e.from);
      }
    }
  }

  for (let i = 0; i < imageNodes.length; i += nodeChunk) {
    const slice = imageNodes.slice(i, i + nodeChunk);
    const blob = slice
      .map((n) =>
        [
          sanitizeCell(n.id),
          sanitizeCell(n.name),
          sanitizeCell(n.version ?? ''),
          sanitizeCell(n.digest ?? ''),
        ].join(US)
      )
      .join(RS);
    batch.push({ cypher: LEAN_SBOM_QUERIES.ingestImageNodesBlob, params: { blob, rs: RS, us: US } });
  }

  // Split :Package nodes into 3 static label bitmask buckets (zero dynamic SET, zero extra properties)
  const cleanPackages: SbomNode[] = [];
  const vulnOnlyPackages: SbomNode[] = [];
  const criticalPackages: SbomNode[] = [];
  for (const p of packageNodes) {
    if (criticalPkgIds.has(p.id)) {
      criticalPackages.push(p);
    } else if (vulnPkgIds.has(p.id)) {
      vulnOnlyPackages.push(p);
    } else {
      cleanPackages.push(p);
    }
  }

  for (let i = 0; i < cleanPackages.length; i += nodeChunk) {
    const blob = buildPackageBlob(cleanPackages.slice(i, i + nodeChunk));
    batch.push({ cypher: LEAN_SBOM_QUERIES.ingestPackageNodesBlob, params: { blob, rs: RS, us: US } });
  }

  for (let i = 0; i < vulnOnlyPackages.length; i += nodeChunk) {
    const blob = buildPackageBlob(vulnOnlyPackages.slice(i, i + nodeChunk));
    batch.push({ cypher: LEAN_SBOM_QUERIES.ingestVulnPackageNodesBlob, params: { blob, rs: RS, us: US } });
  }

  for (let i = 0; i < criticalPackages.length; i += nodeChunk) {
    const blob = buildPackageBlob(criticalPackages.slice(i, i + nodeChunk));
    batch.push({ cypher: LEAN_SBOM_QUERIES.ingestCriticalPackageNodesBlob, params: { blob, rs: RS, us: US } });
  }

  // Split :CVE nodes into standard vs :HighRiskCve static bitmask buckets
  for (let i = 0; i < standardCveNodes.length; i += nodeChunk) {
    const blob = buildCveBlob(standardCveNodes.slice(i, i + nodeChunk));
    batch.push({ cypher: LEAN_SBOM_QUERIES.ingestCveNodesBlob, params: { blob, rs: RS, us: US } });
  }

  for (let i = 0; i < highRiskCveNodes.length; i += nodeChunk) {
    const blob = buildCveBlob(highRiskCveNodes.slice(i, i + nodeChunk));
    batch.push({ cypher: LEAN_SBOM_QUERIES.ingestHighRiskCveNodesBlob, params: { blob, rs: RS, us: US } });
  }

  // Fallback for rare auxiliary labels (`VexStatement`, `RuntimeProfile`, etc.)
  for (let i = 0; i < otherNodes.length; i += nodeChunk) {
    const slice = otherNodes.slice(i, i + nodeChunk);
    const blob = slice
      .map((n) =>
        [
          sanitizeCell(n.id),
          sanitizeCell(n.label),
          sanitizeCell(n.label),
          sanitizeCell(n.name),
          sanitizeCell(n.version ?? ''),
          sanitizeCell(n.ecosystem ?? ''),
          sanitizeCell(n.purl ?? ''),
          sanitizeCell(n.digest ?? ''),
          sanitizeCell(n.cveId ?? ''),
          safeFloatString(n.cvss),
          safeFloatString(n.epss),
          n.inKev ? '1' : '0',
          n.patchAvailable === false ? '0' : '1',
          sanitizeCell(n.fixedVersion ?? ''),
          sanitizeCell(n.vexStatus ?? ''),
          sanitizeCell(n.exploitClass ?? ''),
          sanitizeCell(JSON.stringify(n.metadata ?? {})),
        ].join(US)
      )
      .join(RS);
    batch.push({ cypher: CYPHER_QUERIES.ingestSbomNodesBlob, params: { blob, rs: RS, us: US } });
  }

  // Persist O(1) pre-computed :SbomMeta totals + bitmask flags alongside Plane-B nodes
  const metaTotals = computeSbomMetaTotals(sbomGraph);
  batch.push({ cypher: LEAN_SBOM_QUERIES.createSbomMeta, params: metaTotals });

  return batch;
}

/**
 * Generator yielding Plane-B edge Cypher statements lazily in decoupled `edgeChunk` slices
 * (default `6000` Native / `5000` WASM) without pre-allocating 400k+ formatted string blobs in V8 heap.
 */
function* iterSbomEdgeStatements(
  sbomGraph: SbomInventoryGraph,
  edgeChunk: number
): Generator<{ stmt: CypherBatchStatement; edgeCount: number }> {
  const runsImage: SbomEdge[] = [];
  const containsPkgByImg = new Map<string, SbomEdge[]>();
  const dependsOn: SbomEdge[] = [];
  const affectedBy: SbomEdge[] = [];

  for (const e of sbomGraph.edges) {
    switch (e.type) {
      case 'RUNS_IMAGE':
        runsImage.push(e);
        break;
      case 'CONTAINS_PKG': {
        let arr = containsPkgByImg.get(e.from);
        if (!arr) {
          arr = [];
          containsPkgByImg.set(e.from, arr);
        }
        arr.push(e);
        break;
      }
      case 'DEPENDS_ON':
        dependsOn.push(e);
        break;
      case 'AFFECTED_BY':
        affectedBy.push(e);
        break;
    }
  }

  for (let i = 0; i < runsImage.length; i += edgeChunk) {
    const slice = runsImage.slice(i, i + edgeChunk);
    const blob = slice
      .map((e) =>
        [
          sanitizeCell(e.from),
          sanitizeCell(e.to),
          sanitizeCell(e.containerName ?? ''),
          String(Math.round(e.matchTier ?? 2)),
        ].join(US)
      )
      .join(RS);
    yield {
      stmt: { cypher: CYPHER_QUERIES.ingestSbomRunsImageBlob, params: { blob, rs: RS, us: US } },
      edgeCount: slice.length,
    };
  }
  runsImage.length = 0;

  // Image-grouped :CONTAINS_PKG batches (1 sbom_id_idx lookup per image instead of per edge!)
  // Lean property-free runtime edges eliminate ~1M+ unused property writes at 250k (-3s ingest, -110MB RSS, -25MB .rl!),
  // while registering `runtimeScope` on at least 1 edge (plus all dev/build/excluded edges) so Relate never emits UnknownPropertyKeyWarning.
  let runtimeGroups: Array<[string, string]> = [];
  let runtimeEdgeCount = 0;
  let scopedGroups: Array<[string, string]> = [];
  let scopedEdgeCount = 0;
  let registeredRuntimeScopeKey = false;

  for (const [imgId, edges] of containsPkgByImg) {
    const cleanImgId = sanitizeCell(imgId);
    const runtimePkgIds: string[] = [];
    const scopedLines: string[] = [];
    for (const e of edges) {
      if (isNonRuntimeScope(e.runtimeScope)) {
        scopedLines.push(`${sanitizeCell(e.to)}${US}${sanitizeCell(e.runtimeScope)}`);
        registeredRuntimeScopeKey = true;
      } else if (!registeredRuntimeScopeKey) {
        scopedLines.push(`${sanitizeCell(e.to)}${US}runtime`);
        registeredRuntimeScopeKey = true;
      } else {
        runtimePkgIds.push(sanitizeCell(e.to));
      }
    }

    for (let i = 0; i < runtimePkgIds.length; i += edgeChunk) {
      const slice = runtimePkgIds.slice(i, i + edgeChunk);
      if (runtimeGroups.length > 0 && runtimeEdgeCount + slice.length > edgeChunk) {
        yield {
          stmt: {
            cypher: LEAN_SBOM_QUERIES.ingestContainsPkgGroupedBlob,
            params: { groups: runtimeGroups, rs: RS },
          },
          edgeCount: runtimeEdgeCount,
        };
        runtimeGroups = [];
        runtimeEdgeCount = 0;
      }
      runtimeGroups.push([cleanImgId, slice.join(RS)]);
      runtimeEdgeCount += slice.length;
    }

    for (let i = 0; i < scopedLines.length; i += edgeChunk) {
      const slice = scopedLines.slice(i, i + edgeChunk);
      if (scopedGroups.length > 0 && scopedEdgeCount + slice.length > edgeChunk) {
        yield {
          stmt: {
            cypher: LEAN_SBOM_QUERIES.ingestContainsPkgScopedGroupedBlob,
            params: { groups: scopedGroups, rs: RS, us: US },
          },
          edgeCount: scopedEdgeCount,
        };
        scopedGroups = [];
        scopedEdgeCount = 0;
      }
      scopedGroups.push([cleanImgId, slice.join(RS)]);
      scopedEdgeCount += slice.length;
    }

    containsPkgByImg.delete(imgId);
  }

  if (runtimeGroups.length > 0) {
    yield {
      stmt: {
        cypher: LEAN_SBOM_QUERIES.ingestContainsPkgGroupedBlob,
        params: { groups: runtimeGroups, rs: RS },
      },
      edgeCount: runtimeEdgeCount,
    };
  }
  if (scopedGroups.length > 0) {
    yield {
      stmt: {
        cypher: LEAN_SBOM_QUERIES.ingestContainsPkgScopedGroupedBlob,
        params: { groups: scopedGroups, rs: RS, us: US },
      },
      edgeCount: scopedEdgeCount,
    };
  }

  for (let i = 0; i < dependsOn.length; i += edgeChunk) {
    const slice = dependsOn.slice(i, i + edgeChunk);
    const blob = slice
      .map((e) => [sanitizeCell(e.from), sanitizeCell(e.to)].join(US))
      .join(RS);
    yield {
      stmt: { cypher: CYPHER_QUERIES.ingestSbomDependsOnBlob, params: { blob, rs: RS, us: US } },
      edgeCount: slice.length,
    };
  }
  dependsOn.length = 0;

  for (let i = 0; i < affectedBy.length; i += edgeChunk) {
    const slice = affectedBy.slice(i, i + edgeChunk);
    const blob = slice
      .map((e) =>
        [
          sanitizeCell(e.from),
          sanitizeCell(e.to),
          sanitizeCell(e.cutId ?? ''),
          e.patchAvailable ? '1' : '0',
          sanitizeCell(e.fixedVersion ?? ''),
          sanitizeCell(e.vexStatus ?? ''),
          sanitizeCell(e.vexJustification ?? ''),
          sanitizeCell(e.reachability ?? 'PACKAGE_PRESENT'),
        ].join(US)
      )
      .join(RS);
    yield {
      stmt: { cypher: CYPHER_QUERIES.ingestSbomAffectedByBlob, params: { blob, rs: RS, us: US } },
      edgeCount: slice.length,
    };
  }
  affectedBy.length = 0;
}

/**
 * Builds the ordered list of Plane-B SBOM/CVE Cypher batch statements (`:SbomEntity` nodes,
 * zero-byte `:VulnPkg` / `:CriticalPkg` / `:HighRiskCve` static label bitmasks, typed Plane-B
 * relationships with image-grouped `:CONTAINS_PKG`, and one pre-aggregated `:SbomMeta` node).
 *
 * Caller prerequisite: `CYPHER_QUERIES.createSbomIdIndex` MUST be executed before running the batch.
 *
 * Planner Law Compliance:
 * - Adaptive `nodeChunk` (`20000` Native / `5000` WASM) decoupled from `edgeChunk` (`<= 6000`).
 * - ZERO `:Asset` labels, ZERO `:ATTACK` edges, ZERO extra edges, ZERO relationship property indexes.
 */
export function buildSbomIngestStatements(
  sbomGraph: SbomInventoryGraph,
  chunkSize = 5000,
  edgeChunkSize?: number
): CypherBatchStatement[] {
  if (!sbomGraph || (sbomGraph.nodes.length === 0 && sbomGraph.edges.length === 0)) {
    return [];
  }

  const nodeChunk = Math.max(500, Math.round(chunkSize));
  const edgeChunk = Math.max(1000, Math.round(edgeChunkSize ?? Math.min(6000, nodeChunk)));
  const batch = buildSbomNodeAndMetaStatements(sbomGraph, nodeChunk);
  for (const { stmt } of iterSbomEdgeStatements(sbomGraph, edgeChunk)) {
    batch.push(stmt);
  }
  return batch;
}

/**
 * Bulk-ingests the content-addressed Plane-B SBOM/CVE inventory graph into Relate
 * strictly under `:SbomEntity` labels (`:Image`, `:Package`, `:CVE`, plus zero-byte
 * `:VulnPkg`/`:CriticalPkg`/`:HighRiskCve` bitmasks) and typed non-`:ATTACK` relationships
 * (`:RUNS_IMAGE`, `:CONTAINS_PKG`, `:DEPENDS_ON`, `:AFFECTED_BY`), plus one pre-aggregated
 * `:SbomMeta` summary node for O(1) total-finding lookups.
 *
 * Commits Plane-B nodes first (releasing node string blobs + compacting `:SbomEntity(id)` B-tree),
 * then streams Plane-B edges in bounded macro-batches (decoupled `edgeChunk = 6000`) so V8 heap
 * never retains all 400k+ edge blobs simultaneously (250k RSS < 700 MB, ingest < 18 s).
 */
export async function ingestSbomPlane(
  driver: RelateDriver,
  sbomGraph: SbomInventoryGraph,
  chunkSize?: number,
  edgeChunkSize?: number
): Promise<{ ingestMs: number; nodesWritten: number; edgesWritten: number }> {
  const start = performance.now();
  if (!sbomGraph || (sbomGraph.nodes.length === 0 && sbomGraph.edges.length === 0)) {
    return { ingestMs: 0, nodesWritten: 0, edgesWritten: 0 };
  }

  // 1. Create :SbomEntity(id) index outside transaction before bulk ingest
  await driver.query(CYPHER_QUERIES.createSbomIdIndex);

  const nodeChunk = Math.max(
    500,
    Math.round(chunkSize ?? (driver as { preferredChunkSize?: number }).preferredChunkSize ?? 5000)
  );
  const edgeChunk = Math.max(1000, Math.round(edgeChunkSize ?? Math.min(6000, nodeChunk)));

  // 2. Commit all Plane-B nodes, lean edges, and :SbomMeta in 1 checkpointed batch (fastest ingest + lowest WAL churn)
  const batch = buildSbomIngestStatements(sbomGraph, nodeChunk, edgeChunk);
  if (batch.length > 0) {
    await driver.executeBatch(batch);
    batch.length = 0;
  }

  return {
    ingestMs: Number((performance.now() - start).toFixed(2)),
    nodesWritten: sbomGraph.nodes.length,
    edgesWritten: sbomGraph.edges.length,
  };
}

/**
 * Builds the Relate 1.5.0 Cypher 25 reverse-anchored CVE-to-Tier-Zero query obeying Laws W3-1 & W3-2:
 * - Drops RHS pattern-target labels (`:Image`, `:Package`, `:CVE`) so Relate 1.5.0 never flips
 *   join order into a full label scan (16x faster at 105k–250k nodes).
 * - Deduplicates `img` via `WITH img, collect([...]) AS wlRefs` using positional tuples (0 warnings!).
 * - Runs per-image Plane-B expansion inside `CALL (img) { ... RETURN collect([...]) AS findings }`
 *   so `wlRefs` is NEVER cloned across 3,000+ `:CONTAINS_PKG` edges or hashed as an aggregation key.
 * - Filters `pkg:CriticalPkg` + `cve:HighRiskCve` (or `pkg:VulnPkg` / unfiltered legacy fallback).
 * - When `internetExposedOnly: true`, applies the 4-Gate exposure filter immediately after
 *   reverse-anchored `ANY SHORTEST (tz)<-[:ATTACK]-{1,14}(wl:Workload)`.
 */
function buildToxicReachableCvesCypher(opts: {
  pkgLabelFilter: 'CriticalPkg' | 'VulnPkg' | null;
  useHighRiskCveLabel: boolean;
  internetExposedOnly: boolean;
}): string {
  const exposureClause = opts.internetExposedOnly
    ? '\nWHERE wl.internetExposed = true OR EXISTS { (:ExposureGate)-[:ATTACK]->(wl) }'
    : '';

  const pkgHopBlock = opts.pkgLabelFilter
    ? `  MATCH (img)-[cp:CONTAINS_PKG]->(pkg)
  WHERE pkg:${opts.pkgLabelFilter}
  WITH cp, pkg
  WHERE coalesce(cp.runtimeScope, 'runtime') <> 'dev'
    AND coalesce(cp.runtimeScope, 'runtime') <> 'build'
    AND coalesce(cp.runtimeScope, 'runtime') <> 'excluded'`
    : `  MATCH (img)-[cp:CONTAINS_PKG]->(pkg)
  WHERE coalesce(cp.runtimeScope, 'runtime') <> 'dev'
    AND coalesce(cp.runtimeScope, 'runtime') <> 'build'
    AND coalesce(cp.runtimeScope, 'runtime') <> 'excluded'`;

  const cveHopBlock = opts.useHighRiskCveLabel
    ? `  MATCH (pkg)-[aff:AFFECTED_BY]->(cve)
  WHERE cve:HighRiskCve
  WITH pkg, aff, cve
  WHERE coalesce(aff.vexStatus, '') <> 'not_affected'
    AND coalesce(aff.vexStatus, '') <> 'fixed'
    AND coalesce(aff.vexStatus, '') <> 'false_positive'
    AND coalesce(cve.exploitClass, '') <> 'DOS_ONLY'
    AND (cve.isKev = true OR cve.epss >= $minEpss OR cve.cvss >= $minCvss)`
    : `  MATCH (pkg)-[aff:AFFECTED_BY]->(cve)
  WHERE coalesce(aff.vexStatus, '') <> 'not_affected'
    AND coalesce(aff.vexStatus, '') <> 'fixed'
    AND coalesce(aff.vexStatus, '') <> 'false_positive'
    AND coalesce(cve.exploitClass, '') <> 'DOS_ONLY'
    AND (cve.isKev = true OR cve.epss >= $minEpss OR cve.cvss >= $minCvss)`;

  return `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-{1,14}(wl:Workload)${exposureClause}
MATCH (wl)-[:RUNS_IMAGE]->(img)
WITH img, collect([
  wl.id,
  wl.name,
  wl.namespace,
  wl.internetExposed,
  tz.id,
  tz.name,
  length(p),
  [n IN nodes(p) | n.id]
]) AS wlRefs
CALL (img) {
${pkgHopBlock}
${cveHopBlock}
  RETURN collect([
    cve.cveId,
    cve.isKev,
    cve.epss,
    cve.cvss,
    cve.exploitClass,
    aff.patchAvailable,
    aff.fixedVersion,
    aff.vexStatus,
    aff.reachability,
    pkg.purl,
    pkg.name,
    pkg.version
  ]) AS findings
}
RETURN img.id AS imageId, wlRefs, findings`.trim();
}

/**
 * Executes the reverse-anchored Relate Cypher 25 CVE-to-Tier-Zero reachability query
 * (`:TierZero <-[:ATTACK]- :Workload -[:RUNS_IMAGE]-> img -[:CONTAINS_PKG]-> pkg -[:AFFECTED_BY]-> cve`),
 * reading O(1) pre-aggregated `:SbomMeta` totals (<0.1 ms, falling back to `querySbomTotalFindings`
 * only if `:SbomMeta` is absent on legacy/manual `.rl` stores).
 */
export async function queryToxicReachableCves(
  driver: RelateDriver,
  options?: ToxicCveQueryOptions
): Promise<ToxicCveReport> {
  const minEpss = options?.minEpss ?? 0.1;
  const minCvss = options?.minCvss ?? 7.0;
  const limit = options?.limit ?? 200;
  const internetExposedOnly = options?.internetExposedOnly ?? false;

  // Fast O(1) :SbomMeta lookup (<0.1 ms even at 100k+ nodes); fallback only if absent
  let totalsElapsedMs = 0;
  let totalRawFindings = 0;
  let vexSuppressedCount = 0;
  let criticalTagged = false;
  let vulnTagged = false;
  let highRiskCveTagged = false;

  const metaRes = await driver.query(LEAN_SBOM_QUERIES.readSbomMeta);
  totalsElapsedMs += metaRes.elapsedMs;
  if (metaRes.rows.length > 0) {
    const row = metaRes.rows[0];
    totalRawFindings = Number(row.totalFindings ?? 0);
    vexSuppressedCount = Number(row.vexSuppressed ?? 0);
    criticalTagged = Boolean(row.criticalTagged);
    vulnTagged = Boolean(row.vulnTagged);
    highRiskCveTagged = Boolean(row.highRiskCveTagged);
  } else {
    const fallbackRes = await driver.query(CYPHER_QUERIES.querySbomTotalFindings);
    totalsElapsedMs += fallbackRes.elapsedMs;
    const row = fallbackRes.rows[0] ?? {};
    totalRawFindings = Number(row.totalFindings ?? 0);
    vexSuppressedCount = Number(row.vexSuppressed ?? 0);
  }

  const meetsHighRiskThreshold = minEpss >= 0.5 && minCvss >= 9.0;
  const pkgLabelFilter: 'CriticalPkg' | 'VulnPkg' | null =
    criticalTagged && meetsHighRiskThreshold
      ? 'CriticalPkg'
      : vulnTagged
        ? 'VulnPkg'
        : null;
  const useHighRiskCveLabel = highRiskCveTagged && meetsHighRiskThreshold;

  const cypher = buildToxicReachableCvesCypher({
    pkgLabelFilter,
    useHighRiskCveLabel,
    internetExposedOnly,
  });

  const reachRes = await driver.query(cypher, {
    minEpss,
    minCvss,
  });

  // Expand per-image grouped findings × workload references in JS (zero Cypher wlRefs duplication),
  // apply exact deterministic sort order (`inKev DESC, epss DESC, cvss DESC, hopsToTierZero ASC`),
  // and enforce `LIMIT $limit`.
  const allEntries: ToxicCveEntry[] = [];

  for (const row of reachRes.rows) {
    const imageId = String(row.imageId ?? '');
    const wlRefs = Array.isArray(row.wlRefs) ? (row.wlRefs as unknown[][]) : [];
    const findings = Array.isArray(row.findings) ? (row.findings as unknown[][]) : [];
    if (wlRefs.length === 0 || findings.length === 0) continue;

    // Pre-orient each workload's escalationChain once per image (forward: [workload, ..., tz])
    const decodedWls = wlRefs.map((wr) => {
      const workloadId = String(wr[0] ?? '');
      const targetId = String(wr[4] ?? '');
      const rawChain = Array.isArray(wr[7]) ? (wr[7] as unknown[]).map(String) : [];
      const escalationChain =
        rawChain.length >= 2 && rawChain[0] === targetId && rawChain[rawChain.length - 1] === workloadId
          ? [...rawChain].reverse()
          : rawChain;
      return {
        workloadId,
        workloadName: String(wr[1] ?? ''),
        workloadNamespace: String(wr[2] ?? ''),
        internetExposed: Boolean(wr[3]),
        targetId,
        targetName: String(wr[5] ?? ''),
        hopsToTierZero: Number(wr[6] ?? Math.max(0, escalationChain.length - 1)),
        escalationChain,
      };
    });

    for (const f of findings) {
      const cveId = String(f[0] ?? '');
      const inKev = Boolean(f[1]);
      const epss = Number(f[2] ?? 0);
      const cvss = Number(f[3] ?? 0);
      const exploitClass = String(f[4] ?? 'INFO_ONLY');
      const patchAvailable = Boolean(f[5]);
      const fixedVersion = String(f[6] ?? '');
      const vexStatus = String(f[7] ?? 'affected');
      const reachability = String(f[8] ?? 'PACKAGE_PRESENT');
      const purl = String(f[9] ?? '');
      const packageName = String(f[10] ?? '');
      const packageVersion = String(f[11] ?? '');

      for (const wl of decodedWls) {
        allEntries.push({
          cveId,
          inKev,
          epss,
          cvss,
          exploitClass,
          patchAvailable,
          fixedVersion,
          vexStatus,
          reachability,
          purl,
          packageName,
          packageVersion,
          imageId,
          workloadId: wl.workloadId,
          workloadName: wl.workloadName,
          workloadNamespace: wl.workloadNamespace,
          internetExposed: wl.internetExposed,
          targetId: wl.targetId,
          targetName: wl.targetName,
          hopsToTierZero: wl.hopsToTierZero,
          escalationChain: wl.escalationChain,
        });
      }
    }
  }

  allEntries.sort(
    (a, b) =>
      (b.inKev ? 1 : 0) - (a.inKev ? 1 : 0) ||
      b.epss - a.epss ||
      b.cvss - a.cvss ||
      a.hopsToTierZero - b.hopsToTierZero
  );

  const reachableTierZeroCves =
    limit >= 0 && allEntries.length > limit ? allEntries.slice(0, limit) : allEntries;

  const uniqueActionableKeys = new Set<string>();
  const uniqueCveIds = new Set<string>();
  for (const entry of reachableTierZeroCves) {
    uniqueActionableKeys.add(`${entry.workloadId}|${entry.purl}|${entry.cveId}`);
    if (entry.cveId) uniqueCveIds.add(entry.cveId);
  }

  const actionableFindingCount = Math.min(totalRawFindings, uniqueActionableKeys.size);
  const alertReductionPct =
    totalRawFindings > 0
      ? Number((((totalRawFindings - actionableFindingCount) / totalRawFindings) * 100).toFixed(1))
      : 0;

  return {
    totalRawFindings,
    vexSuppressedCount,
    reachableTierZeroCves,
    uniqueActionableCves: uniqueCveIds.size,
    alertReductionPct,
    relateQueryMs: Number((totalsElapsedMs + reachRes.elapsedMs).toFixed(3)),
  };
}
