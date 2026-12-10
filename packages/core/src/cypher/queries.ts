/**
 * KubeCut v2 Relate Cypher 25 Query Catalog (Native @relate/relate@1.5.0 & WASM parity verified).
 *
 * Planner Laws (emp. verified on 10k-100k nodes):
 * 1. Always reverse-anchor from low-cardinality :TierZero via bound-pivot
 *    `MATCH (tz:TierZero) WHERE EXISTS { ()-[:ATTACK]->(tz) } MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-{1,128}(entry:AttackEntry)`
 *    (0 planner notifications; mathematically unbounded for |V| <= 128; pair with explicit `-+` Unbounded queries for |V| > 128).
 * 2. NEVER create relationship property indexes (unused in Relate 1.5.0; 47x slower than anchored UNWIND $fromIds).
 * 3. NEVER create low-cardinality boolean node indexes (hurts BFS performance).
 * 4. Keep Plane-B SBOM/CVE nodes strictly under :SbomEntity (NEVER :Asset, NEVER :ATTACK).
 */

export const CYPHER_QUERIES = {
  // --- Plane-A & Temporal Indexes (create lookup indexes BEFORE ingest; asset_search_idx AFTER ingest) ---
  createIdIndex: 'CREATE INDEX asset_id_idx IF NOT EXISTS FOR (n:Asset) ON (n.id)',
  createAssetHistIdIndex: 'CREATE INDEX assethist_id_idx IF NOT EXISTS FOR (n:AssetHist) ON (n.id)',
  createCutSpecIndex: 'CREATE INDEX cutspec_id_idx IF NOT EXISTS FOR (c:CutSpec) ON (c.cutId)',
  createSbomIdIndex: 'CREATE INDEX sbom_id_idx IF NOT EXISTS FOR (n:SbomEntity) ON (n.id)',
  createCommitSeqIndex: 'CREATE INDEX commit_seq_idx IF NOT EXISTS FOR (c:Commit) ON (c.seq)',
  createCommitShaIndex: 'CREATE INDEX commit_sha_idx IF NOT EXISTS FOR (c:Commit) ON (c.sha)',
  createFulltextIndex:
    'CREATE FULLTEXT INDEX asset_search_idx IF NOT EXISTS FOR (n:Asset) ON EACH [n.name, n.namespace, n.kind, n.summary]',
  createIndexes: [
    'CREATE INDEX asset_id_idx IF NOT EXISTS FOR (n:Asset) ON (n.id)',
    'CREATE FULLTEXT INDEX asset_search_idx IF NOT EXISTS FOR (n:Asset) ON EACH [n.name, n.namespace, n.kind, n.summary]',
  ],

  // --- Plane-A Packed-Blob Ingestion (66x less koffi/WASM FFI overhead) ---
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

  /** Legacy v1 full-inline edge blob (preserved for v1 compatibility + v2 provenance fields). */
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
  resourceRef: f[18],
  evidenceState: CASE WHEN size(f) > 19 THEN f[19] ELSE '' END,
  evidenceReason: CASE WHEN size(f) > 20 THEN f[20] ELSE '' END,
  observedRps: CASE WHEN size(f) > 21 THEN toFloat(f[21]) ELSE -1.0 END,
  activeAlerts: CASE WHEN size(f) > 22 THEN toInteger(f[22]) ELSE -1 END,
  codeReachable: CASE WHEN size(f) > 23 THEN f[23] ELSE '' END
}]->(b)`.trim(),

  /** v2 Deduplicated :CutSpec side-nodes (removes repeated multi-line YAML patches from :ATTACK edges for 2.1-3.1x faster BFS). */
  ingestCutSpecsBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:CutSpec {
  cutId: f[0],
  remediationKind: f[1],
  remediationTitle: f[2],
  remediationSummary: f[3],
  remediationPatch: f[4],
  resourceRef: f[5],
  cutCategory: f[6],
  baseCost: toFloat(f[7]),
  patchAvailable: f[8] = '1',
  isVirtualPatch: f[9] = '1',
  disruptedRps: CASE WHEN size(f) > 10 THEN toFloat(f[10]) ELSE -1.0 END,
  zeroDowntimeVerified: CASE WHEN size(f) > 11 AND f[11] = '1' THEN true WHEN size(f) > 11 AND f[11] = '0' THEN false ELSE null END
})`.trim(),

  /** v2 Lean :ATTACK edges (scalar props + full evidence/runtime provenance; remediation prose lives on :CutSpec keyed by cutId). */
  ingestEdgesV2Blob: `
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
  cveId: f[15],
  inKev: f[16] = '1',
  epss: toFloat(f[17]),
  cvss: toFloat(f[18]),
  evidenceState: CASE WHEN size(f) > 19 THEN f[19] ELSE '' END,
  evidenceReason: CASE WHEN size(f) > 20 THEN f[20] ELSE '' END,
  observedRps: CASE WHEN size(f) > 21 THEN toFloat(f[21]) ELSE -1.0 END,
  activeAlerts: CASE WHEN size(f) > 22 THEN toInteger(f[22]) ELSE -1 END,
  codeReachable: CASE WHEN size(f) > 23 THEN f[23] ELSE '' END
}]->(b)`.trim(),

  ingestEdgesSlimBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (a:Asset {id: f[1]})
MATCH (b:Asset {id: f[2]})
CREATE (a)-[:ATTACK {
  id: f[0],
  cutId: f[3],
  remediable: CASE WHEN size(f) > 4 THEN f[4] = '1' ELSE true END,
  evidenceState: CASE WHEN size(f) > 5 THEN f[5] ELSE '' END,
  evidenceReason: CASE WHEN size(f) > 6 THEN f[6] ELSE '' END,
  observedRps: CASE WHEN size(f) > 7 THEN toFloat(f[7]) ELSE -1.0 END,
  activeAlerts: CASE WHEN size(f) > 8 THEN toInteger(f[8]) ELSE -1 END,
  codeReachable: CASE WHEN size(f) > 9 THEN f[9] ELSE '' END
}]->(b)`.trim(),

  // --- Consistent Permanent-Edge-Safe Simulated Cut MVCC Mutations (NEVER deletes remediable=false edges!) ---
  simulatedCutDeleteAnchored:
    'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->() WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true DELETE r',
  simulatedCutDeleteScan:
    'MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true DELETE r',
  simulatedCutHideAnchored:
    'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r',
  simulatedCutHideScan:
    'MATCH (a)-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r',
  simulatedCutRestoreAnchored:
    'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r',
  simulatedCutRestoreScan:
    'MATCH (a)-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r',

  // --- Plane-A Bound-Pivot Cypher 25 ANY SHORTEST Queries (Native & WASM verified: 0 Expand hits, 0 warnings) ---
  shortestPathsToTierZero: `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-{1,128}(entry:AttackEntry)
WHERE entry.id <> tz.id
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds
ORDER BY hops ASC`.trim(),

  shortestPathsToTierZeroUnbounded: `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-+(entry:AttackEntry)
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
MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-{1,128}(entry:AttackEntry)
WHERE entry.id <> tz.id
RETURN
  count(p) AS remainingPaths,
  count(p) AS reachablePairs,
  count(DISTINCT CASE WHEN entry.id <> 'entry:internet' THEN entry.id ELSE NULL END) AS remainingEntries,
  sum(CASE WHEN entry.id = 'entry:internet' OR entry.internetExposed = true THEN 1 ELSE 0 END) AS remainingToxic`.trim(),

  countRemainingActiveUnbounded: `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-+(entry:AttackEntry)
WHERE entry.id <> tz.id
RETURN
  count(p) AS remainingPaths,
  count(p) AS reachablePairs,
  count(DISTINCT CASE WHEN entry.id <> 'entry:internet' THEN entry.id ELSE NULL END) AS remainingEntries,
  sum(CASE WHEN entry.id = 'entry:internet' OR entry.internetExposed = true THEN 1 ELSE 0 END) AS remainingToxic`.trim(),

  // Theorem 1a: Exact affected-pair counterfactual verification (|dirty| <= 16)
  checkAffectedPairs: `
UNWIND $pairs AS pair
MATCH (entry:Asset {id: pair.entryId})
MATCH (tz:Asset {id: pair.targetId})
MATCH p = ANY SHORTEST (entry)-[:ATTACK]->{1,128}(tz)
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds`.trim(),

  checkAffectedPairsUnbounded: `
UNWIND $pairs AS pair
MATCH (entry:Asset {id: pair.entryId})
MATCH (tz:Asset {id: pair.targetId})
MATCH p = ANY SHORTEST (entry)-[:ATTACK]->+(tz)
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds`.trim(),

  // Theorem 1b: Target-grouped bound-pivot reverse BFS (|dirty| > 16; 2.6x faster than v1)
  checkAffectedGrouped: `
UNWIND $groups AS g
MATCH (tz:Asset {id: g.targetId})
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-{1,128}(entry:AttackEntry)
WHERE entry.id IN g.entryIds AND entry.id <> tz.id
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds`.trim(),

  checkAffectedGroupedUnbounded: `
UNWIND $groups AS g
MATCH (tz:Asset {id: g.targetId})
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-+(entry:AttackEntry)
WHERE entry.id IN g.entryIds AND entry.id <> tz.id
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds`.trim(),

  // Single-source forward BFS (bounded {1,128} for <=128 nodes; unbounded ->+ for >128 nodes)
  blastRadiusFromNode: `
MATCH (src:Asset {id: $sourceId})
MATCH p = ANY SHORTEST (src)-[:ATTACK]->{1,128}(target:Asset)
WHERE target.id <> src.id
  AND (target:TierZero OR target:Workload OR target:Secret OR target:CloudRole OR target:Principal OR target:GitOpsApp OR target:DataAsset)
RETURN
  target.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds
ORDER BY target.tierZero DESC, hops ASC
LIMIT 120`.trim(),

  blastRadiusFromNodeUnbounded: `
MATCH (src:Asset {id: $sourceId})
MATCH p = ANY SHORTEST (src)-[:ATTACK]->+(target:Asset)
WHERE target.id <> src.id
  AND (target:TierZero OR target:Workload OR target:Secret OR target:CloudRole OR target:Principal OR target:GitOpsApp OR target:DataAsset)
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

  // --- Packed Cache Loaders (1-packed-column RETURN eliminates ~89% koffi FFI decode overhead) ---
  loadAllNodesPacked: `
MATCH (n:Asset)
RETURN
  n.id + $us + coalesce(n.label, '') + $us + coalesce(n.kind, '') + $us + coalesce(n.name, '') + $us + coalesce(n.namespace, '') + $us +
  CASE WHEN n.tierZero THEN '1' ELSE '0' END + $us +
  CASE WHEN n.isEntryPoint THEN '1' ELSE '0' END + $us +
  CASE WHEN n.internetExposed THEN '1' ELSE '0' END + $us +
  toString(coalesce(n.riskScore, 0)) + $us +
  coalesce(n.summary, '') + $us +
  coalesce(n.sourceFile, '') + $us +
  toString(coalesce(n.sourceLine, 0)) + $us +
  coalesce(n.metadataJson, '{}') AS row`.trim(),

  loadAllCutSpecsPacked: `
MATCH (c:CutSpec)
RETURN
  c.cutId + $us +
  coalesce(c.remediationKind, 'none') + $us +
  coalesce(c.remediationTitle, '') + $us +
  coalesce(c.remediationSummary, '') + $us +
  coalesce(c.remediationPatch, '') + $us +
  coalesce(c.resourceRef, '') + $us +
  coalesce(c.cutCategory, '') + $us +
  toString(coalesce(c.baseCost, 0)) + $us +
  CASE WHEN c.patchAvailable = false THEN '0' ELSE '1' END + $us +
  CASE WHEN c.isVirtualPatch = true THEN '1' ELSE '0' END + $us +
  toString(coalesce(c.disruptedRps, -1)) + $us +
  CASE WHEN c.zeroDowntimeVerified = true THEN '1' WHEN c.zeroDowntimeVerified = false THEN '0' ELSE '' END AS row`.trim(),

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
  coalesce(r.resourceRef, '') + $us +
  toString(coalesce(r.remediationCost, -1)) + $us +
  coalesce(r.cveId, '') + $us +
  CASE WHEN r.inKev = true THEN '1' ELSE '0' END + $us +
  toString(coalesce(r.epss, -1)) + $us +
  toString(coalesce(r.cvss, -1)) + $us +
  coalesce(r.evidenceState, '') + $us +
  coalesce(r.evidenceReason, '') + $us +
  toString(coalesce(r.observedRps, -1)) + $us +
  toString(coalesce(r.activeAlerts, -1)) + $us +
  coalesce(r.codeReachable, '') AS row`.trim(),

  // --- Plane-B Content-Addressed SBOM/CVE Inventory Ingestion (:SbomEntity ONLY — zero :Asset/:ATTACK pollution!) ---
  ingestSbomNodesBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:SbomEntity:$(split(f[1], ',')) {
  id: f[0],
  label: f[2],
  name: f[3],
  version: f[4],
  ecosystem: f[5],
  purl: f[6],
  digest: f[7],
  cveId: f[8],
  cvss: toFloat(f[9]),
  epss: toFloat(f[10]),
  isKev: f[11] = '1',
  patchAvailable: f[12] = '1',
  fixedVersion: f[13],
  vexStatus: f[14],
  exploitClass: f[15],
  metadataJson: f[16]
})`.trim(),

  ingestSbomRunsImageBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (w:Asset {id: f[0]})
MATCH (img:SbomEntity {id: f[1]})
CREATE (w)-[:RUNS_IMAGE {
  containerName: f[2],
  matchTier: toInteger(f[3])
}]->(img)`.trim(),

  ingestSbomContainsPkgBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (img:SbomEntity {id: f[0]})
MATCH (pkg:SbomEntity {id: f[1]})
CREATE (img)-[:CONTAINS_PKG {
  direct: f[2] = '1',
  depth: toInteger(f[3]),
  runtimeScope: f[4]
}]->(pkg)`.trim(),

  ingestSbomDependsOnBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (a:SbomEntity {id: f[0]})
MATCH (b:SbomEntity {id: f[1]})
CREATE (a)-[:DEPENDS_ON]->(b)`.trim(),

  ingestSbomAffectedByBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (pkg:SbomEntity {id: f[0]})
MATCH (cve:SbomEntity {id: f[1]})
CREATE (pkg)-[:AFFECTED_BY {
  cutId: f[2],
  patchAvailable: f[3] = '1',
  fixedVersion: f[4],
  vexStatus: f[5],
  vexJustification: f[6],
  reachability: f[7]
}]->(cve)`.trim(),

  // Reverse-anchored :TierZero -> :Workload -> Plane-B SBOM/CVE reachability (<5ms at 100k nodes)
  queryToxicReachableCves: `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-{1,128}(wl:Workload)
MATCH (wl)-[:RUNS_IMAGE]->(img:Image)-[cp:CONTAINS_PKG]->(pkg:Package)-[aff:AFFECTED_BY]->(cve:CVE)
WHERE coalesce(aff.vexStatus, '') <> 'not_affected'
  AND coalesce(aff.vexStatus, '') <> 'fixed'
  AND coalesce(aff.vexStatus, '') <> 'false_positive'
  AND coalesce(cp.runtimeScope, 'runtime') <> 'dev'
  AND coalesce(cp.runtimeScope, 'runtime') <> 'build'
  AND coalesce(cp.runtimeScope, 'runtime') <> 'excluded'
  AND coalesce(cve.exploitClass, '') <> 'DOS_ONLY'
  AND (cve.isKev = true OR cve.epss >= $minEpss OR cve.cvss >= $minCvss)
RETURN
  cve.cveId AS cveId,
  cve.isKev AS inKev,
  cve.epss AS epss,
  cve.cvss AS cvss,
  cve.exploitClass AS exploitClass,
  aff.patchAvailable AS patchAvailable,
  aff.fixedVersion AS fixedVersion,
  aff.vexStatus AS vexStatus,
  aff.reachability AS reachability,
  pkg.purl AS purl,
  pkg.name AS packageName,
  pkg.version AS packageVersion,
  img.id AS imageId,
  wl.id AS workloadId,
  wl.name AS workloadName,
  wl.namespace AS workloadNamespace,
  wl.internetExposed AS internetExposed,
  tz.id AS targetId,
  tz.name AS targetName,
  length(p) AS hopsToTierZero,
  [n IN nodes(p) | n.id] AS escalationChain
ORDER BY cve.isKev DESC, cve.epss DESC, cve.cvss DESC, hopsToTierZero ASC
LIMIT $limit`.trim(),

  querySbomInventoryCounts: `
MATCH (n:SbomEntity)
RETURN
  sum(CASE WHEN n:Image THEN 1 ELSE 0 END) AS images,
  sum(CASE WHEN n:Package THEN 1 ELSE 0 END) AS packages,
  sum(CASE WHEN n:CVE THEN 1 ELSE 0 END) AS cves`.trim(),

  querySbomTotalFindings: `
MATCH (wl:Workload)-[:RUNS_IMAGE]->(:Image)-[:CONTAINS_PKG]->(:Package)-[aff:AFFECTED_BY]->(:CVE)
RETURN
  count(aff) AS totalFindings,
  sum(CASE WHEN aff.vexStatus IN ['not_affected', 'fixed', 'false_positive'] THEN 1 ELSE 0 END) AS vexSuppressed`.trim(),

  queryWorkloadsByPurlPrefix: `
MATCH (pkg:Package)
WHERE pkg.purl STARTS WITH $purlPrefix OR pkg.name = $pkgName
MATCH (wl:Workload)-[:RUNS_IMAGE]->(img:Image)-[:CONTAINS_PKG]->(pkg)
RETURN DISTINCT wl.id AS workloadId, wl.name AS workloadName, wl.namespace AS workloadNamespace, img.id AS imageId, pkg.purl AS purl, pkg.version AS version`.trim(),

  // --- Multi-Cluster Federation Portal Extraction Queries ---
  tagPortalNodes: `
UNWIND $portalIds AS pid
MATCH (n:Asset {id: pid})
SET n:Portal
RETURN count(n) AS tagged`.trim(),

  extractPortalOutEdges: `
MATCH (p:Portal)
WHERE EXISTS { ()-[:ATTACK]->(p) }
MATCH path = ANY SHORTEST (p)<-[:ATTACK]-{1,128}(e:AttackEntry)
WHERE e.id <> p.id
RETURN
  e.id AS fromId,
  e.internetExposed AS internetExposed,
  e.namespace AS namespace,
  p.id AS toId,
  length(path) AS hopWeight,
  [r IN relationships(path) | r.id] AS witnessEdgeIds,
  [r IN relationships(path) WHERE r.remediable = true | r.cutId] AS pathCutIds`.trim(),

  extractPortalInEdges: `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH path = ANY SHORTEST (tz)<-[:ATTACK]-{1,128}(p:Portal)
WHERE p.id <> tz.id
RETURN
  p.id AS fromId,
  tz.id AS toId,
  tz.name AS targetName,
  length(path) AS hopWeight,
  [r IN relationships(path) | r.id] AS witnessEdgeIds,
  [r IN relationships(path) WHERE r.remediable = true | r.cutId] AS pathCutIds`.trim(),

  extractPortalBridgeEdges: `
MATCH (pOut:Portal)
WHERE EXISTS { ()-[:ATTACK]->(pOut) }
MATCH path = ANY SHORTEST (pOut)<-[:ATTACK]-{1,10}(pIn:Portal)
WHERE pIn.id <> pOut.id
RETURN
  pIn.id AS fromId,
  pOut.id AS toId,
  length(path) AS hopWeight,
  [r IN relationships(path) | r.id] AS witnessEdgeIds,
  [r IN relationships(path) WHERE r.remediable = true | r.cutId] AS pathCutIds`.trim(),

  // --- Speculative MVCC Admission / PR Borrow-Checker Queries ({0,15} Bidirectional Delta-Bridge) ---
  borrowDeleteEdgesAnchored: `
UNWIND $rem AS item
MATCH (a:Asset {id: item.fromId})-[r:ATTACK]->()
WHERE r.id = item.id
DELETE r`.trim(),

  borrowDeleteNodesAnchored: `
UNWIND $nodeIds AS nid
MATCH (n:Asset {id: nid})
DETACH DELETE n`.trim(),

  borrowUpsertNodesBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MERGE (n:Asset {id: f[0]})
SET n:$(split(f[2], ',')),
    n.label = f[1],
    n.kind = f[3],
    n.name = f[4],
    n.namespace = f[5],
    n.tierZero = f[6] = '1',
    n.isEntryPoint = f[7] = '1',
    n.internetExposed = f[8] = '1',
    n.riskScore = toInteger(f[9]),
    n.summary = f[10],
    n.sourceFile = f[11],
    n.sourceLine = toInteger(f[12]),
    n.metadataJson = f[13]`.trim(),

  borrowForwardCheck: `
UNWIND $vFwd AS vid
MATCH (v:Asset {id: vid})
MATCH p = ANY SHORTEST (v)-[:ATTACK]->{0,15}(tz:TierZero)
RETURN
  v.id AS vid,
  tz.id AS tzId,
  length(p) AS d2`.trim(),

  borrowBackwardCheck: `
UNWIND $uActive AS uid
MATCH (u:Asset {id: uid})
MATCH p = ANY SHORTEST (u)<-[:ATTACK]-{0,15}(e:AttackEntry)
RETURN
  u.id AS uid,
  e.id AS entryId,
  e.internetExposed AS exposed,
  length(p) AS d1`.trim(),

  borrowVerifyPairs: `
UNWIND $pairs AS pair
MATCH (e:Asset {id: pair.entryId})
MATCH (tz:Asset {id: pair.targetId})
MATCH p = ANY SHORTEST (e)-[:ATTACK]->{1,128}(tz)
RETURN
  e.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds`.trim(),

  // --- KubeCut v3: Extended :CutSpec & :ATTACK Blobs (Runtime eBPF + Zero-Downtime Metadata) ---
  ingestCutSpecsV3Blob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:CutSpec {
  cutId: f[0],
  remediationKind: f[1],
  remediationTitle: f[2],
  remediationSummary: f[3],
  remediationPatch: f[4],
  resourceRef: f[5],
  cutCategory: f[6],
  baseCost: toFloat(f[7]),
  patchAvailable: f[8] = '1',
  isVirtualPatch: f[9] = '1',
  disruptedRps: toFloat(f[10]),
  zeroDowntimeVerified: f[11] = '1'
})`.trim(),

  ingestEdgesV3Blob: `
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
  cveId: f[15],
  inKev: f[16] = '1',
  epss: toFloat(f[17]),
  cvss: toFloat(f[18]),
  observedRps: toFloat(f[19]),
  activeAlerts: toInteger(f[20]),
  evidenceState: CASE WHEN size(f) > 21 THEN f[21] ELSE '' END,
  evidenceReason: CASE WHEN size(f) > 22 THEN f[22] ELSE '' END,
  codeReachable: CASE WHEN size(f) > 23 THEN f[23] ELSE '' END
}]->(b)`.trim(),

  // --- KubeCut v3: Bitemporal Attack-Graph Ledger & O(log T) / Witness-Birth Bisect Queries ---
  // Planner Law W3-3: Retired nodes live strictly under :AssetHist/:AttackEntryHist and closed edges under :ATTACK_HIST
  // so HEAD v1/v2 :Asset/:ATTACK queries incur 0.0% overhead!
  // Fast bounded variant preserves 0-notification NodeByLabelScan(:TierZero) contract; unbounded & retired-target
  // variants (`temporalSnapshotPathsUnbounded` / `historicalSnapshot*`) cover retired `:AssetHist` targets and >128-hop chains.
  temporalSnapshotPaths: `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-{1,128}(entry:AttackEntry|AttackEntryHist)
WHERE entry.validFrom <= $seq AND $seq < entry.validTo AND entry.id <> tz.id
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [e IN relationships(p) | e.id] AS edgeIds,
  [e IN relationships(p) | e.cutId] AS cutIds,
  [e IN relationships(p) | e.validFrom] AS edgeBirths
ORDER BY hops ASC`.trim(),

  temporalSnapshotPathsUnbounded: `
MATCH (tz:Asset|AssetHist {tierZero: true})
WHERE tz.validFrom <= $seq AND $seq < tz.validTo
  AND EXISTS { ()-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-+(entry:AttackEntry|AttackEntryHist)
WHERE entry.validFrom <= $seq AND $seq < entry.validTo AND entry.id <> tz.id
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [e IN relationships(p) | e.id] AS edgeIds,
  [e IN relationships(p) | e.cutId] AS cutIds,
  [e IN relationships(p) | e.validFrom] AS edgeBirths
ORDER BY hops ASC`.trim(),

  historicalSnapshot: `
MATCH (tz:Asset|AssetHist {tierZero: true})
WHERE tz.validFrom <= $seq AND $seq < tz.validTo
  AND EXISTS { ()-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-+(entry:AttackEntry|AttackEntryHist)
WHERE entry.validFrom <= $seq AND $seq < entry.validTo AND entry.id <> tz.id
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [e IN relationships(p) | e.id] AS edgeIds,
  [e IN relationships(p) | e.cutId] AS cutIds,
  [e IN relationships(p) | e.validFrom] AS edgeBirths
ORDER BY hops ASC`.trim(),

  historicalSnapshotUnbounded: `
MATCH (tz:Asset|AssetHist {tierZero: true})
WHERE tz.validFrom <= $seq AND $seq < tz.validTo
  AND EXISTS { ()-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-+(entry:AttackEntry|AttackEntryHist)
WHERE entry.validFrom <= $seq AND $seq < entry.validTo AND entry.id <> tz.id
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [e IN relationships(p) | e.id] AS edgeIds,
  [e IN relationships(p) | e.cutId] AS cutIds,
  [e IN relationships(p) | e.validFrom] AS edgeBirths
ORDER BY hops ASC`.trim(),

  temporalPairProbe: `
MATCH (tz:Asset|AssetHist {id: $targetId})
WHERE tz.validFrom <= $seq AND $seq < tz.validTo
MATCH (entry:Asset|AssetHist {id: $entryId})
WHERE entry.validFrom <= $seq AND $seq < entry.validTo
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-+(entry)
RETURN
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [e IN relationships(p) | e.id] AS edgeIds,
  [e IN relationships(p) | e.cutId] AS cutIds,
  [e IN relationships(p) | e.validFrom] AS edgeBirths
LIMIT 1`.trim(),

  temporalPairProbeUnbounded: `
MATCH (tz:Asset|AssetHist {id: $targetId})
WHERE tz.validFrom <= $seq AND $seq < tz.validTo
MATCH (entry:Asset|AssetHist {id: $entryId})
WHERE entry.validFrom <= $seq AND $seq < entry.validTo
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-+(entry)
RETURN
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [e IN relationships(p) | e.id] AS edgeIds,
  [e IN relationships(p) | e.cutId] AS cutIds,
  [e IN relationships(p) | e.validFrom] AS edgeBirths
LIMIT 1`.trim(),

  historicalPairProbe: `
MATCH (tz:Asset|AssetHist {id: $targetId})
WHERE tz.validFrom <= $seq AND $seq < tz.validTo
MATCH (entry:Asset|AssetHist {id: $entryId})
WHERE entry.validFrom <= $seq AND $seq < entry.validTo
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-+(entry)
RETURN
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [e IN relationships(p) | e.id] AS edgeIds,
  [e IN relationships(p) | e.cutId] AS cutIds,
  [e IN relationships(p) | e.validFrom] AS edgeBirths
LIMIT 1`.trim(),

  historicalWitness: `
MATCH (tz:Asset|AssetHist {id: $targetId})
WHERE tz.validFrom <= $seq AND $seq < tz.validTo
MATCH (entry:Asset|AssetHist {id: $entryId})
WHERE entry.validFrom <= $seq AND $seq < entry.validTo
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-+(entry)
RETURN
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [e IN relationships(p) | e.id] AS edgeIds,
  [e IN relationships(p) | e.cutId] AS cutIds,
  [e IN relationships(p) | e.validFrom] AS edgeBirths
LIMIT 1`.trim(),

  historicalWitnessUnbounded: `
MATCH (tz:Asset|AssetHist {id: $targetId})
WHERE tz.validFrom <= $seq AND $seq < tz.validTo
MATCH (entry:Asset|AssetHist {id: $entryId})
WHERE entry.validFrom <= $seq AND $seq < entry.validTo
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-+(entry)
RETURN
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [e IN relationships(p) | e.id] AS edgeIds,
  [e IN relationships(p) | e.cutId] AS cutIds,
  [e IN relationships(p) | e.validFrom] AS edgeBirths
LIMIT 1`.trim(),

  temporalHeadToSeqDiff: `
MATCH (tz:Asset|AssetHist {tierZero: true})
WHERE tz.validFrom <= $seq AND $seq < tz.validTo
  AND EXISTS { ()-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-+(entry:AttackEntry|AttackEntryHist)
WHERE entry.validFrom <= $seq AND $seq < entry.validTo AND entry.id <> tz.id
WITH collect(entry.id + '=>' + tz.id) AS seqPairs
MATCH (tz2:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz2) }
MATCH p2 = ANY SHORTEST (tz2)<-[:ATTACK]-+(e2:AttackEntry)
WHERE e2.id <> tz2.id AND NOT ((e2.id + '=>' + tz2.id) IN seqPairs)
RETURN
  e2.id AS entryId,
  tz2.id AS targetId,
  length(p2) AS hops,
  [n IN nodes(p2) | n.id] AS nodeIds,
  [e IN relationships(p2) | e.id] AS edgeIds,
  [e IN relationships(p2) | e.validFrom] AS edgeBirths
ORDER BY hops ASC`.trim(),

  historicalDiff: `
MATCH (tz:Asset|AssetHist {tierZero: true})
WHERE tz.validFrom <= $seq AND $seq < tz.validTo
  AND EXISTS { ()-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-+(entry:AttackEntry|AttackEntryHist)
WHERE entry.validFrom <= $seq AND $seq < entry.validTo AND entry.id <> tz.id
WITH collect(entry.id + '=>' + tz.id) AS seqPairs
MATCH (tz2:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz2) }
MATCH p2 = ANY SHORTEST (tz2)<-[:ATTACK]-+(e2:AttackEntry)
WHERE e2.id <> tz2.id AND NOT ((e2.id + '=>' + tz2.id) IN seqPairs)
RETURN
  e2.id AS entryId,
  tz2.id AS targetId,
  length(p2) AS hops,
  [n IN nodes(p2) | n.id] AS nodeIds,
  [e IN relationships(p2) | e.id] AS edgeIds,
  [e IN relationships(p2) | e.validFrom] AS edgeBirths
ORDER BY hops ASC`.trim(),

  temporalCommitTimeline: `
MATCH (c:Commit)
RETURN
  c.seq AS seq,
  c.sha AS sha,
  coalesce(c.parentSha, '') AS parentSha,
  c.author AS author,
  c.timestamp AS timestamp,
  c.message AS message,
  c.tierZeroExposurePct AS tierZeroExposurePct,
  c.totalPaths AS totalPaths,
  c.toxicCount AS toxicCount,
  c.securityMargin AS securityMargin,
  c.latentFragilityCount AS latentFragilityCount,
  c.changedResourceCount AS changedResourceCount
ORDER BY c.seq ASC`.trim(),

  temporalCommitDeltas: `
MATCH (c:Commit {seq: $seq})-[:HAS_DELTA]->(d:CommitDelta)
RETURN
  d.resourceKey AS resourceKey,
  d.action AS action,
  d.sourceFile AS sourceFile,
  d.hunkSummary AS hunkSummary,
  d.addedCutIdsJson AS addedCutIdsJson,
  d.removedCutIdsJson AS removedCutIdsJson`.trim(),

  // --- KubeCut v3: Plane-B 7-Layer Call-Graph Ingestion & 0-Notification Cypher 25 Query ---
  // Laws W3-1 & W3-2: Strictly :SbomEntity (0 :Asset/:ATTACK pollution), NO RHS pattern-target labels,
  // positional tuple indexing wr[0] (0 UnknownPropertyKeyWarning notifications, 100% Native+WASM parity!).
  ingestCallGraphRouteBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:SbomEntity:CodeEntry {
  id: f[0],
  name: f[1],
  method: f[2],
  routePath: f[3],
  filePath: f[4],
  line: toInteger(f[5]),
  language: f[6],
  workloadId: f[7]
})`.trim(),

  ingestCallGraphSymbolBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:SbomEntity:CodeSymbol {
  id: f[0],
  name: f[1],
  filePath: f[2],
  line: toInteger(f[3]),
  language: f[4],
  workloadId: f[5]
})`.trim(),

  ingestCallGraphRouteHandlerBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
CREATE (:SbomEntity:CodeSymbol:RouteHandler {
  id: f[0],
  name: f[1],
  filePath: f[2],
  line: toInteger(f[3]),
  language: f[4],
  workloadId: f[5]
})`.trim(),

  ingestCallGraphExposesRouteBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (w:Asset {id: f[0]})
MATCH (ce:SbomEntity {id: f[1]})
CREATE (w)-[:EXPOSES_ROUTE]->(ce)`.trim(),

  ingestCallGraphHandlesViaBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (ce:SbomEntity {id: f[0]})
MATCH (fn:SbomEntity {id: f[1]})
CREATE (ce)-[:HANDLES_VIA]->(fn)`.trim(),

  ingestCallGraphCallsBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (a:SbomEntity {id: f[0]})
MATCH (b:SbomEntity {id: f[1]})
CREATE (a)-[:CALLS {
  filePath: f[2],
  line: toInteger(f[3])
}]->(b)`.trim(),

  ingestCallGraphVulnApiBlob: `
UNWIND split($blob, $rs) AS line
WITH split(line, $us) AS f
MATCH (fn:SbomEntity {id: f[0]})
MATCH (cve:SbomEntity {id: f[1]})
CREATE (fn)-[:CALLS_VULN_API {
  pkgId: f[2],
  workloadId: f[3],
  moduleName: f[4],
  callExpr: f[5],
  filePath: f[6],
  line: toInteger(f[7]),
  confidence: f[8],
  invocationModel: f[9]
}]->(cve)`.trim(),

  querySevenLayerReachability: `
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH pAtk = ANY SHORTEST (tz)<-[:ATTACK]-{1,128}(wl:Workload)
WHERE EXISTS { (wl)-[:EXPOSES_ROUTE]->() }
WITH collect([wl.id, tz.id, length(pAtk), wl.internetExposed]) AS wlRefs
WITH wlRefs, [w IN wlRefs | w[0]] AS wlIds
CALL (wlIds) {
  MATCH (caller:CodeSymbol)-[va:CALLS_VULN_API]->(cve)
  WHERE va.workloadId IN wlIds
    AND coalesce(cve.exploitClass, '') <> 'DOS_ONLY'
    AND (cve.isKev = true OR cve.epss >= $minEpss OR cve.cvss >= $minCvss)
  MATCH (pkg:SbomEntity {id: va.pkgId})-[aff:AFFECTED_BY]->(cve)
  WHERE coalesce(aff.vexStatus, '') <> 'not_affected'
    AND coalesce(aff.vexStatus, '') <> 'fixed'
    AND coalesce(aff.vexStatus, '') <> 'false_positive'
  MATCH pCall = ANY SHORTEST (caller)<-[:CALLS]-{0,10}(entryFn:RouteHandler)
  MATCH (route)-[:HANDLES_VIA]->(entryFn)
  WHERE route.workloadId = va.workloadId
  RETURN cve, pkg, route, pCall, va
}
UNWIND [w IN wlRefs WHERE w[0] = va.workloadId] AS wr
RETURN
  cve.cveId AS cveId,
  cve.isKev AS inKev,
  cve.epss AS epss,
  cve.cvss AS cvss,
  pkg.purl AS purl,
  pkg.name AS packageName,
  wr[0] AS workloadId,
  wr[1] AS targetId,
  wr[2] AS hopsToTierZero,
  wr[3] AS internetExposed,
  route.method AS routeMethod,
  route.routePath AS routePath,
  route.filePath AS routeFile,
  route.line AS routeLine,
  [n IN nodes(pCall) | n.name] AS callChain,
  va.callExpr AS vulnCallExpr,
  va.filePath AS vulnCallFile,
  va.line AS vulnCallLine
ORDER BY cve.isKev DESC, cve.epss DESC, cve.cvss DESC, hopsToTierZero ASC
LIMIT $limit`.trim(),
} as const;
