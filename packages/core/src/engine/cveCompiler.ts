import type {
  AttackEdgeKind,
  CanonicalImageRef,
  CompiledGraph,
  CutCategory,
  EdgeEvidenceState,
  GraphEdge,
  GraphNode,
  NormalizedArtifactScan,
  NormalizedPackage,
  NormalizedVulnerability,
  RemediationKind,
  SbomEdge,
  SbomInventoryGraph,
  SbomNode,
  Severity,
  SupplyChainBundle,
  WorkloadCveContext,
} from '../model/types.js';
import { TECHNIQUES } from '../model/techniques.js';
import { DEFAULT_OFFLINE_INTEL, type OfflineIntelCatalog } from '../data/offlineIntel.js';
import { normalizeImageRef } from '../parser/imageRef.js';
import {
  enrichAndClassifyVulnerabilities,
  isActionableAttackCve,
  isVulnerabilitySuppressedOrNonRuntime,
} from '../intel/threatIntel.js';

export interface AttachSupplyChainOptions {
  /**
   * - `'cve-gated'` (default when SBOM/scan covers a workload): routes internet ingress through
   *   `entry:internet -> gate:expose/<wl> -> wl` via active RCE/AuthBypass CVE edges and clears
   *   `wNode.internetExposed = false` (recording `metadata.hasPublicIngress = true`) so cutting
   *   `pkg-upgrade:` or suppressing CVEs drops `toxicCombinations` `1 -> 0` (Blueprint Resolution C2).
   * - `'assumed-breach'`: preserves v1 direct `entry:internet -> wl` edges untouched while still
   *   populating Plane-B `sbomGraph` and container-escape / cluster-network / SSRF edges.
   */
  exposureModel?: 'cve-gated' | 'assumed-breach';
  /** Per-workload runtime security context (seccomp, caps, non-root, webhook NetPol isolation, images). */
  workloadContexts?: Map<string, WorkloadCveContext>;
  /** Custom offline threat-intel catalog (defaults to genuine CC0-1.0 KEV + curated cloud-native catalog). */
  offlineIntel?: OfflineIntelCatalog;
}

export interface MatchedScanResult {
  scan: NormalizedArtifactScan;
  matchedImageRef: CanonicalImageRef;
  matchTier: 1 | 2 | 3 | 4;
  confidence: number;
  containerName: string;
}

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const VEX_CONSERVATIVE_RANK: Record<string, number> = {
  exploitable: 6,
  affected: 5,
  under_investigation: 4,
  unknown: 3,
  fixed: 2,
  false_positive: 1,
  not_affected: 0,
};

const REACHABILITY_CONSERVATIVE_RANK: Record<string, number> = {
  RUNTIME_LOADED: 4,
  STATIC_CALLGRAPH: 3,
  IMPORT_REACHABLE: 2,
  PACKAGE_PRESENT: 1,
  UNREACHABLE: 0,
};

/**
 * 4-Tier deterministic OCI image reference matcher linking a Kubernetes workload's
 * container images (and optional `trivy k8s` workloadHint / `kubecut.io/sbom-ref`)
 * to ingested SBOM / scanner artifacts with zero false tag mismatches.
 */
export function matchWorkloadImagesToScans(
  workload: {
    id: string;
    namespace: string;
    kind: string;
    name: string;
    images: string[];
    sbomRefAnnotation?: string;
  },
  scans: NormalizedArtifactScan[],
  warnings: string[]
): MatchedScanResult[] {
  const results: MatchedScanResult[] = [];
  const seenScanIds = new Set<number>();
  const normWlImages = workload.images.map((raw, idx) => ({
    raw,
    ref: normalizeImageRef(raw),
    containerName: `container-${idx}`,
  }));

  for (let si = 0; si < scans.length; si++) {
    const scan = scans[si];
    let best: MatchedScanResult | null = null;

    // Tier 1: Exact content-addressable @sha256 / @sha512 digest match (confidence 1.0)
    for (const wlImg of normWlImages) {
      if (!wlImg.ref.digest) continue;
      for (const sRef of scan.imageRefs) {
        if (sRef.digest && sRef.digest === wlImg.ref.digest) {
          best = {
            scan,
            matchedImageRef: sRef,
            matchTier: 1,
            confidence: 1.0,
            containerName: wlImg.containerName,
          };
          break;
        }
      }
      if (best) break;
    }

    // Tier 2: Exact canonical `registry/repository:tag` match for explicit non-latest tags (confidence 0.95)
    if (!best) {
      for (const wlImg of normWlImages) {
        if (!wlImg.ref.canonicalTagKey || wlImg.ref.tag === 'latest') continue;
        for (const sRef of scan.imageRefs) {
          if (sRef.canonicalTagKey && sRef.canonicalTagKey === wlImg.ref.canonicalTagKey) {
            best = {
              scan,
              matchedImageRef: sRef,
              matchTier: 2,
              confidence: 0.95,
              containerName: wlImg.containerName,
            };
            break;
          }
        }
        if (best) break;
      }
    }

    // Tier 3: Direct `trivy k8s` workloadHint OR explicit `kubecut.io/sbom-ref` annotation (confidence 0.95)
    if (!best && scan.workloadHint) {
      const h = scan.workloadHint;
      if (
        h.namespace.toLowerCase() === workload.namespace.toLowerCase() &&
        h.kind.toLowerCase() === workload.kind.toLowerCase() &&
        h.name.toLowerCase() === workload.name.toLowerCase()
      ) {
        const imgRef =
          scan.imageRefs[0] ??
          normWlImages[0]?.ref ??
          normalizeImageRef(`${workload.namespace}/${workload.name}:latest`);
        best = {
          scan,
          matchedImageRef: imgRef,
          matchTier: 3,
          confidence: 0.95,
          containerName: normWlImages[0]?.containerName ?? 'container-0',
        };
      }
    }

    if (!best && workload.sbomRefAnnotation) {
      const anno = workload.sbomRefAnnotation.trim().toLowerCase();
      const hit =
        scan.sourceFile.toLowerCase().includes(anno) ||
        scan.imageRefs.some(
          (r) =>
            r.raw.toLowerCase() === anno ||
            r.canonicalId.toLowerCase() === anno ||
            r.repoKey.toLowerCase() === anno
        );
      if (hit) {
        const imgRef =
          scan.imageRefs[0] ??
          normWlImages[0]?.ref ??
          normalizeImageRef(workload.sbomRefAnnotation);
        best = {
          scan,
          matchedImageRef: imgRef,
          matchTier: 3,
          confidence: 0.95,
          containerName: normWlImages[0]?.containerName ?? 'container-0',
        };
      }
    }

    // Tier 4: Mutable `:latest` fallback ONLY when both sides share exact `repoKey` and tag is `latest`
    if (!best) {
      for (const wlImg of normWlImages) {
        if (wlImg.ref.tag !== 'latest') continue;
        for (const sRef of scan.imageRefs) {
          if (sRef.repoKey === wlImg.ref.repoKey && sRef.tag === 'latest') {
            warnings.push(
              `Workload ${workload.namespace}/${workload.name} matched SBOM ${scan.sourceFile} on mutable :latest tag (${wlImg.ref.repoKey}:latest); pin container images by @sha256 digest.`
            );
            best = {
              scan,
              matchedImageRef: sRef,
              matchTier: 4,
              confidence: 0.75,
              containerName: wlImg.containerName,
            };
            break;
          }
        }
        if (best) break;
      }
    }

    if (best && !seenScanIds.has(si)) {
      seenScanIds.add(si);
      results.push(best);
    }
  }

  return results;
}

function mergeVulnerability(
  existing: NormalizedVulnerability,
  incoming: NormalizedVulnerability
): NormalizedVulnerability {
  const isSuppressed = (s: NormalizedVulnerability['vexStatus']) =>
    s === 'not_affected' || s === 'fixed' || s === 'false_positive';

  // VEX suppression or explicit analyst `exploitable` takes precedence over default `affected`
  const vexStatus = isSuppressed(incoming.vexStatus)
    ? incoming.vexStatus
    : isSuppressed(existing.vexStatus)
      ? existing.vexStatus
      : incoming.vexStatus === 'exploitable'
        ? 'exploitable'
        : existing.vexStatus;

  const fixedVersions = [...new Set([...existing.fixedVersions, ...incoming.fixedVersions])];
  const vendorStatus =
    existing.vendorStatus === 'will_not_fix' || incoming.vendorStatus === 'will_not_fix'
      ? 'will_not_fix'
      : fixedVersions.length > 0
        ? 'fixed'
        : existing.vendorStatus !== 'unknown'
          ? existing.vendorStatus
          : incoming.vendorStatus;

  return {
    ...existing,
    aliases: [...new Set([...existing.aliases, ...incoming.aliases])],
    fixedVersions: vendorStatus === 'will_not_fix' ? [] : fixedVersions,
    vendorStatus,
    severity:
      SEVERITY_RANK[incoming.severity] > SEVERITY_RANK[existing.severity]
        ? incoming.severity
        : existing.severity,
    cvssScore: Math.max(existing.cvssScore ?? 0, incoming.cvssScore ?? 0) || existing.cvssScore || incoming.cvssScore,
    cvssVector: existing.cvssVector ?? incoming.cvssVector,
    cwes: [...new Set([...existing.cwes, ...incoming.cwes])],
    vexStatus,
    vexJustification: existing.vexJustification ?? incoming.vexJustification,
    inKev: Boolean(existing.inKev || incoming.inKev),
    kevRansomware: Boolean(existing.kevRansomware || incoming.kevRansomware),
    epssScore: Math.max(existing.epssScore ?? 0, incoming.epssScore ?? 0) || existing.epssScore || incoming.epssScore,
    epssPercentile:
      Math.max(existing.epssPercentile ?? 0, incoming.epssPercentile ?? 0) ||
      existing.epssPercentile ||
      incoming.epssPercentile,
    exploitClass:
      existing.exploitClass && existing.exploitClass !== 'INFO_ONLY'
        ? existing.exploitClass
        : incoming.exploitClass,
    reachability: existing.reachability ?? incoming.reachability,
  };
}

/**
 * Attaches parsed SBOM, scanner, VEX, and threat-intelligence findings onto a CompiledGraph:
 * 1. Builds deduplicated Plane-B `graph.sbomGraph` (`:SbomEntity:Image`, `:Package`, `:CVE` — ZERO `:Asset` or `:ATTACK` pollution).
 * 2. Applies Serial AND-Gate Decomposition (`:ExposureGate`, `:RuntimeGate`) on Plane A for actionable
 *    `REMOTE_RCE`, `AUTH_BYPASS`, `K8S_CLUSTER_NET_RCE`, `CONTAINER_ESCAPE`, and `SSRF_IMDS` CVEs.
 * 3. Enforces Blueprint Resolution C2 (`wNode.internetExposed = false` + `metadata.hasPublicIngress = true`
 *    in `cve-gated` mode so cutting `pkg-upgrade:` drops `toxicCombinations` `1 -> 0`).
 */
export function attachSupplyChainAndCves(
  graph: CompiledGraph,
  bundle: SupplyChainBundle,
  options?: AttachSupplyChainOptions
): CompiledGraph {
  const offlineIntel: OfflineIntelCatalog = options?.offlineIntel ?? DEFAULT_OFFLINE_INTEL;
  const exposureModel = options?.exposureModel ?? 'cve-gated';
  const workloadContexts = options?.workloadContexts;

  // Ensure all scans are enriched with genuine KEV, EPSS, OSV, VEX overlays, and 5-class classification
  enrichAndClassifyVulnerabilities(bundle, offlineIntel);

  const nodeMap = new Map<string, GraphNode>();
  for (const n of graph.nodes) nodeMap.set(n.id, n);

  const edges: GraphEdge[] = [...graph.edges];
  const edgeDedup = new Set<string>();
  let maxEdgeNum = 0;
  for (const e of edges) {
    edgeDedup.add(`${e.from}|${e.to}|${e.kind}|${e.cutId}`);
    const m = /^e(\d+)$/.exec(e.id);
    if (m) maxEdgeNum = Math.max(maxEdgeNum, Number(m[1]));
  }

  const ensureNode = (node: GraphNode): GraphNode => {
    const existing = nodeMap.get(node.id);
    if (existing) {
      existing.tierZero = existing.tierZero || node.tierZero;
      existing.isEntryPoint = existing.isEntryPoint || node.isEntryPoint;
      existing.internetExposed = existing.internetExposed || node.internetExposed;
      existing.riskScore = Math.max(existing.riskScore, node.riskScore);
      existing.metadata = { ...existing.metadata, ...node.metadata };
      return existing;
    }
    nodeMap.set(node.id, node);
    return node;
  };

  const addAttackEdge = (params: {
    from: string;
    to: string;
    kind: AttackEdgeKind;
    cutId: string;
    remediable: boolean;
    remediationKind: RemediationKind | 'none';
    remediationTitle: string;
    remediationSummary: string;
    remediationPatch: string;
    reason: string;
    sourceFile: string;
    sourceLine: number;
    resourceRef: string;
    severityOverride?: Severity;
    cutCategory?: CutCategory;
    patchAvailable?: boolean;
    isVirtualPatch?: boolean;
    cveId?: string;
    inKev?: boolean;
    epss?: number;
    cvss?: number;
    remediationCost?: number;
    evidenceState?: EdgeEvidenceState;
  }): void => {
    if (params.from === params.to) return;
    const key = `${params.from}|${params.to}|${params.kind}|${params.cutId}`;
    if (edgeDedup.has(key)) return;
    edgeDedup.add(key);

    const meta = TECHNIQUES[params.kind];
    edges.push({
      id: `e${++maxEdgeNum}`,
      from: params.from,
      to: params.to,
      kind: params.kind,
      layer: meta.layer,
      technique: meta.technique,
      mitreId: meta.mitreId,
      severity: params.severityOverride ?? meta.severity,
      weight: meta.weight,
      remediable: params.remediable,
      cutId: params.cutId,
      remediationKind: params.remediationKind,
      remediationTitle: params.remediationTitle,
      remediationSummary: params.remediationSummary,
      remediationPatch: params.remediationPatch,
      reason: params.reason,
      sourceFile: params.sourceFile,
      sourceLine: params.sourceLine,
      resourceRef: params.resourceRef,
      cutCategory: params.cutCategory,
      patchAvailable: params.patchAvailable,
      isVirtualPatch: params.isVirtualPatch,
      cveId: params.cveId,
      inKev: params.inKev,
      epss: params.epss,
      cvss: params.cvss,
      remediationCost: params.remediationCost,
      evidenceState: params.evidenceState ?? 'PROVEN',
    });
  };

  // Pre-index hosted workload -> Node(s) from NODE_TO_HOSTED_POD edges
  const nodesForWorkload = new Map<string, string[]>();
  const allNodeIds: string[] = [];
  for (const n of nodeMap.values()) {
    if (n.label === 'Node') allNodeIds.push(n.id);
  }
  for (const e of edges) {
    if (e.kind === 'NODE_TO_HOSTED_POD') {
      const list = nodesForWorkload.get(e.to);
      if (list) list.push(e.from);
      else nodesForWorkload.set(e.to, [e.from]);
    }
  }

  // Plane-B deduplicated maps (:SbomEntity ONLY — zero :Asset/:ATTACK!)
  const sbomNodeMap = new Map<string, SbomNode>();
  const sbomEdgeMap = new Map<string, SbomEdge>();
  const sbomStats = {
    images: 0,
    packages: 0,
    cves: 0,
    affectedEdges: 0,
    vexSuppressed: 0,
    devExcluded: 0,
    dosFiltered: 0,
  };

  const ensureSbomNode = (node: SbomNode): void => {
    const existing = sbomNodeMap.get(node.id);
    if (!existing) {
      sbomNodeMap.set(node.id, node);
      if (node.label === 'Image') sbomStats.images++;
      else if (node.label === 'Package') sbomStats.packages++;
      else if (node.label === 'CVE') sbomStats.cves++;
    } else if (node.label === 'CVE') {
      existing.inKev = Boolean(existing.inKev || node.inKev);
      existing.cvss = Math.max(existing.cvss ?? 0, node.cvss ?? 0) || existing.cvss || node.cvss;
      existing.epss = Math.max(existing.epss ?? 0, node.epss ?? 0) || existing.epss || node.epss;
      if (node.patchAvailable) existing.patchAvailable = true;
      if (!existing.fixedVersion && node.fixedVersion) existing.fixedVersion = node.fixedVersion;
      if ((!existing.exploitClass || existing.exploitClass === 'INFO_ONLY') && node.exploitClass) {
        existing.exploitClass = node.exploitClass;
      }
      // Preserve conservative active status across images on shared :CVE node
      const existingRank = VEX_CONSERVATIVE_RANK[existing.vexStatus ?? 'unknown'] ?? 3;
      const incomingRank = VEX_CONSERVATIVE_RANK[node.vexStatus ?? 'unknown'] ?? 3;
      if (incomingRank > existingRank) {
        existing.vexStatus = node.vexStatus;
      }
    }
  };

  const addSbomEdge = (edge: SbomEdge): void => {
    const key = `${edge.type}|${edge.from}|${edge.to}`;
    const existing = sbomEdgeMap.get(key);
    if (!existing) {
      sbomEdgeMap.set(key, edge);
      if (edge.type === 'AFFECTED_BY') sbomStats.affectedEdges++;
    } else if (edge.type === 'CONTAINS_PKG') {
      if (edge.runtimeScope === 'runtime') existing.runtimeScope = 'runtime';
      if (edge.direct) existing.direct = true;
    } else if (edge.type === 'AFFECTED_BY') {
      // NEVER let one image/workload's `not_affected`/`fixed`/`false_positive` overwrite
      // an active (`affected`/`exploitable`/`under_investigation`/`unknown`) shared Package->CVE edge!
      const existingRank = VEX_CONSERVATIVE_RANK[existing.vexStatus ?? 'unknown'] ?? 3;
      const incomingRank = VEX_CONSERVATIVE_RANK[edge.vexStatus ?? 'unknown'] ?? 3;
      if (incomingRank > existingRank) {
        existing.vexStatus = edge.vexStatus;
        existing.vexJustification = edge.vexJustification;
      } else if (incomingRank === existingRank && !existing.vexJustification && edge.vexJustification) {
        existing.vexJustification = edge.vexJustification;
      }
      const existingReach = REACHABILITY_CONSERVATIVE_RANK[existing.reachability ?? 'PACKAGE_PRESENT'] ?? 1;
      const incomingReach = REACHABILITY_CONSERVATIVE_RANK[edge.reachability ?? 'PACKAGE_PRESENT'] ?? 1;
      if (incomingReach > existingReach) {
        existing.reachability = edge.reachability;
      }
      if (edge.patchAvailable) existing.patchAvailable = true;
      if (!existing.fixedVersion && edge.fixedVersion) existing.fixedVersion = edge.fixedVersion;
    }
  };

  const warnings = [...graph.warnings, ...bundle.warnings];
  const edgesToRemove = new Set<string>();
  const INTERNET_ID = 'entry:internet';

  // Process every Workload node in Plane A
  const workloadNodes = [...nodeMap.values()].filter((n) => n.label === 'Workload');

  for (const wNode of workloadNodes) {
    const ctx = workloadContexts?.get(wNode.id);
    const rawImages = ctx?.images ?? graph.workloadImages?.[wNode.id] ?? [];
    const sbomRefAnno =
      ctx?.sbomRefAnnotation ??
      (typeof wNode.metadata.sbomRef === 'string' ? wNode.metadata.sbomRef : undefined);

    const matchedScans = matchWorkloadImagesToScans(
      {
        id: wNode.id,
        namespace: wNode.namespace,
        kind: wNode.kind,
        name: wNode.name,
        images: rawImages,
        sbomRefAnnotation: sbomRefAnno,
      },
      bundle.scans,
      warnings
    );

    if (matchedScans.length === 0) continue;

    // Deduplicate packages & vulnerabilities across all scans matching this workload
    const mergedPkgs = new Map<string, NormalizedPackage>();
    const mergedVulns = new Map<string, { vuln: NormalizedVulnerability; imgRef: CanonicalImageRef }>();

    for (const ms of matchedScans) {
      const imgId = `img:${ms.matchedImageRef.canonicalId}`;
      ensureSbomNode({
        id: imgId,
        label: 'Image',
        name: ms.matchedImageRef.repoKey,
        version: ms.matchedImageRef.tag,
        digest: ms.matchedImageRef.digest,
        metadata: {
          registry: ms.matchedImageRef.registry,
          repository: ms.matchedImageRef.repository,
          sourceFile: ms.scan.sourceFile,
        },
      });
      addSbomEdge({
        type: 'RUNS_IMAGE',
        from: wNode.id,
        to: imgId,
        containerName: ms.containerName,
        matchTier: ms.matchTier,
      });

      const scanPkgMap = new Map<string, NormalizedPackage>();
      for (const pkg of ms.scan.packages) {
        scanPkgMap.set(pkg.id, pkg);
        const existingPkg = mergedPkgs.get(pkg.id);
        if (!existingPkg) {
          mergedPkgs.set(pkg.id, pkg);
        } else if (pkg.runtimeScope === 'runtime' && existingPkg.runtimeScope !== 'runtime') {
          existingPkg.runtimeScope = 'runtime';
        }

        ensureSbomNode({
          id: pkg.id,
          label: 'Package',
          name: pkg.name,
          version: pkg.version,
          ecosystem: pkg.ecosystem,
          purl: pkg.purl,
          metadata: {
            runtimeScope: pkg.runtimeScope,
            pkgClass: pkg.pkgClass ?? 'unknown',
          },
        });
        addSbomEdge({
          type: 'CONTAINS_PKG',
          from: imgId,
          to: pkg.id,
          direct: pkg.direct,
          depth: pkg.dependencyDepth >= 0 ? pkg.dependencyDepth : 1,
          runtimeScope: pkg.runtimeScope,
        });
      }

      for (const dep of ms.scan.dependencies) {
        if (sbomNodeMap.has(dep.from) && sbomNodeMap.has(dep.to)) {
          addSbomEdge({ type: 'DEPENDS_ON', from: dep.from, to: dep.to });
        }
      }

      for (const v of ms.scan.vulnerabilities) {
        // Key by matched image canonicalId so multi-container workloads NEVER leak VEX status across distinct images
        const key = `${ms.matchedImageRef.canonicalId}|${v.id.toUpperCase()}|${v.packageKey}`;
        const prev = mergedVulns.get(key);
        if (prev) {
          prev.vuln = mergeVulnerability(prev.vuln, v);
        } else {
          mergedVulns.set(key, { vuln: { ...v }, imgRef: ms.matchedImageRef });
        }
      }
    }

    // Populate Plane-B :CVE nodes & :AFFECTED_BY edges and partition actionable attack CVEs
    const remoteRceVulns: Array<{ vuln: NormalizedVulnerability; pkg?: NormalizedPackage; imgRef: CanonicalImageRef }> = [];
    const clusterNetRceVulns: Array<{ vuln: NormalizedVulnerability; pkg?: NormalizedPackage; imgRef: CanonicalImageRef }> = [];
    const containerEscapeVulns: Array<{ vuln: NormalizedVulnerability; pkg?: NormalizedPackage; imgRef: CanonicalImageRef }> = [];
    const ssrfImdsVulns: Array<{ vuln: NormalizedVulnerability; pkg?: NormalizedPackage; imgRef: CanonicalImageRef }> = [];
    let nonReachableCveCount = 0;

    for (const { vuln, imgRef } of mergedVulns.values()) {
      const pkg = mergedPkgs.get(vuln.packageKey);
      const patchAvailable =
        vuln.fixedVersions.length > 0 &&
        vuln.vendorStatus !== 'will_not_fix' &&
        vuln.vendorStatus !== 'end_of_life';
      const minFixed = vuln.fixedVersions[0] ?? '';
      const cveNodeId = `cve:${vuln.id.toUpperCase()}`;

      ensureSbomNode({
        id: cveNodeId,
        label: 'CVE',
        name: vuln.id.toUpperCase(),
        cveId: vuln.id.toUpperCase(),
        cvss: vuln.cvssScore ?? 0,
        epss: vuln.epssScore ?? 0,
        inKev: Boolean(vuln.inKev),
        patchAvailable,
        fixedVersion: minFixed,
        vexStatus: vuln.vexStatus,
        exploitClass: vuln.exploitClass ?? 'INFO_ONLY',
        metadata: {
          severity: vuln.severity,
          kevRansomware: Boolean(vuln.kevRansomware),
        },
      });

      const upgradePrefix = pkg?.pkgClass === 'os-pkgs' ? 'img-upgrade' : 'pkg-upgrade';
      const cveCutId = patchAvailable
        ? `${upgradePrefix}:${imgRef.canonicalTagKey ?? imgRef.repoKey}:${vuln.packageName}@${minFixed}`
        : `zeroday:${vuln.id.toUpperCase()}:${wNode.id}`;

      if (sbomNodeMap.has(vuln.packageKey)) {
        addSbomEdge({
          type: 'AFFECTED_BY',
          from: vuln.packageKey,
          to: cveNodeId,
          cutId: cveCutId,
          patchAvailable,
          fixedVersion: minFixed,
          vexStatus: vuln.vexStatus,
          vexJustification: vuln.vexJustification,
          reachability: vuln.reachability ?? 'PACKAGE_PRESENT',
        });
      }

      if (
        vuln.vexStatus === 'not_affected' ||
        vuln.vexStatus === 'fixed' ||
        vuln.vexStatus === 'false_positive' ||
        vuln.vendorStatus === 'not_affected'
      ) {
        sbomStats.vexSuppressed++;
        nonReachableCveCount++;
        continue;
      }
      if (pkg && (pkg.runtimeScope === 'dev' || pkg.runtimeScope === 'build' || pkg.runtimeScope === 'excluded')) {
        sbomStats.devExcluded++;
        nonReachableCveCount++;
        continue;
      }
      if (vuln.exploitClass === 'DOS_ONLY') {
        sbomStats.dosFiltered++;
        nonReachableCveCount++;
        continue;
      }

      if (!isActionableAttackCve(vuln, pkg)) {
        nonReachableCveCount++;
        continue;
      }

      if (vuln.exploitClass === 'REMOTE_RCE' || vuln.exploitClass === 'AUTH_BYPASS') {
        remoteRceVulns.push({ vuln, pkg, imgRef });
      } else if (vuln.exploitClass === 'K8S_CLUSTER_NET_RCE') {
        clusterNetRceVulns.push({ vuln, pkg, imgRef });
      } else if (vuln.exploitClass === 'CONTAINER_ESCAPE') {
        containerEscapeVulns.push({ vuln, pkg, imgRef });
      } else if (vuln.exploitClass === 'SSRF_IMDS') {
        ssrfImdsVulns.push({ vuln, pkg, imgRef });
      }
    }

    wNode.metadata = {
      ...wNode.metadata,
      sbomAttached: true,
      nonReachableCveCount,
      actionableCveCount:
        remoteRceVulns.length +
        clusterNetRceVulns.length +
        containerEscapeVulns.length +
        ssrfImdsVulns.length,
    };

    // --- Serial AND-Gate 1: Internet Exposure ∧ Remote RCE / AuthBypass (Resolution C2) ---
    const existingIngressEdges = edges.filter(
      (e) => e.from === INTERNET_ID && e.to === wNode.id && e.kind === 'EXPOSES_WORKLOAD'
    );
    const hasPublicIngress =
      ctx?.hasPublicIngress ??
      (wNode.internetExposed ||
        wNode.metadata.hasPublicIngress === true ||
        existingIngressEdges.length > 0);

    if (exposureModel === 'cve-gated' && hasPublicIngress) {
      // Resolution C2: clear wNode.internetExposed so toxicCombinations flows STRICTLY through entry:internet -> gate -> wl
      wNode.internetExposed = false;
      wNode.metadata.hasPublicIngress = true;

      for (const orig of existingIngressEdges) {
        edgesToRemove.add(orig.id);
      }

      const gateId = `gate:expose/${wNode.id}`;
      ensureNode({
        id: gateId,
        label: 'ExposureGate',
        kind: 'ExposureGate',
        name: `ExposureGate (${wNode.namespace}/${wNode.name})`,
        namespace: wNode.namespace,
        tierZero: false,
        isEntryPoint: false,
        internetExposed: true,
        riskScore: remoteRceVulns.length > 0 ? 90 : 30,
        summary: `Serial AND-gate: Public ingress ∧ exploitable remote CVE on ${wNode.namespace}/${wNode.name}`,
        sourceFile: wNode.sourceFile,
        sourceLine: wNode.sourceLine,
        metadata: { targetWorkloadId: wNode.id, gateType: 'internet-exposure' },
      });

      ensureNode({
        id: INTERNET_ID,
        label: 'EntryPoint',
        kind: 'Internet',
        name: 'Internet (0.0.0.0/0)',
        namespace: 'external',
        tierZero: false,
        isEntryPoint: true,
        internetExposed: true,
        riskScore: 80,
        summary: 'External untrusted internet entry point (0.0.0.0/0)',
        sourceFile: existingIngressEdges[0]?.sourceFile ?? wNode.sourceFile,
        sourceLine: existingIngressEdges[0]?.sourceLine ?? wNode.sourceLine,
        metadata: { external: true },
      });

      if (existingIngressEdges.length > 0) {
        for (const orig of existingIngressEdges) {
          addAttackEdge({
            from: INTERNET_ID,
            to: gateId,
            kind: 'EXPOSES_WORKLOAD',
            cutId: orig.cutId,
            remediable: orig.remediable,
            remediationKind: orig.remediationKind,
            remediationTitle: orig.remediationTitle,
            remediationSummary: orig.remediationSummary,
            remediationPatch: orig.remediationPatch,
            reason: orig.reason,
            sourceFile: orig.sourceFile,
            sourceLine: orig.sourceLine,
            resourceRef: orig.resourceRef,
            cutCategory: 'virtual-patch',
            isVirtualPatch: true,
            evidenceState: orig.evidenceState ?? 'PROVEN',
          });
        }
      } else {
        addAttackEdge({
          from: INTERNET_ID,
          to: gateId,
          kind: 'EXPOSES_WORKLOAD',
          cutId: `expose:wl/${wNode.namespace}/${wNode.name}`,
          remediable: true,
          remediationKind: 'restrict-ingress',
          remediationTitle: `Restrict public ingress to ${wNode.namespace}/${wNode.name}`,
          remediationSummary: `Removing public 0.0.0.0/0 exposure or enforcing NetworkPolicy cuts internet reachability to ${wNode.namespace}/${wNode.name}.`,
          remediationPatch: `# Restrict Ingress/Service exposing ${wNode.namespace}/${wNode.name} or apply default-deny NetworkPolicy`,
          reason: `Workload ${wNode.namespace}/${wNode.name} is exposed to external internet traffic.`,
          sourceFile: wNode.sourceFile,
          sourceLine: wNode.sourceLine,
          resourceRef: `${wNode.kind}/${wNode.namespace}/${wNode.name}`,
          cutCategory: 'virtual-patch',
          isVirtualPatch: true,
        });
      }

      // Hop 2: gate:expose/<wl> -[:CVE_EXPLOIT_RCE | CVE_EXPLOIT_AUTH_BYPASS]-> wNode.id
      for (const { vuln, pkg, imgRef } of remoteRceVulns) {
        const patchAvailable =
          vuln.fixedVersions.length > 0 &&
          vuln.vendorStatus !== 'will_not_fix' &&
          vuln.vendorStatus !== 'end_of_life';
        const minFixed = vuln.fixedVersions[0] ?? '';
        const isOs = pkg?.pkgClass === 'os-pkgs';
        const edgeKind: AttackEdgeKind =
          vuln.exploitClass === 'AUTH_BYPASS' ? 'CVE_EXPLOIT_AUTH_BYPASS' : 'CVE_EXPLOIT_RCE';
        const imgTagKey = imgRef.canonicalTagKey ?? imgRef.repoKey;
        const cutId = patchAvailable
          ? `${isOs ? 'img-upgrade' : 'pkg-upgrade'}:${imgTagKey}:${vuln.packageName}@${minFixed}`
          : `zeroday:${vuln.id.toUpperCase()}:${wNode.id}`;

        addAttackEdge({
          from: gateId,
          to: wNode.id,
          kind: edgeKind,
          cutId,
          remediable: patchAvailable,
          remediationKind: patchAvailable ? (isOs ? 'upgrade-base-image' : 'upgrade-package') : 'none',
          remediationTitle: patchAvailable
            ? `Upgrade ${vuln.packageName} to ${minFixed} in ${imgTagKey} (${vuln.id})`
            : `Zero-Day / Unfixed ${vuln.id} in ${vuln.packageName} (apply virtual patch upstream/downstream)`,
          remediationSummary: patchAvailable
            ? `Upgrading ${vuln.packageName} from ${vuln.installedVersion} to ${minFixed} remediates ${vuln.id}${vuln.inKev ? ' [CISA KEV]' : ''} on ${wNode.namespace}/${wNode.name}.`
            : `No upstream fix is available for ${vuln.id}; sever reachability via Ingress/NetworkPolicy, RBAC, or IRSA virtual patches.`,
          remediationPatch: patchAvailable
            ? `# Rebuild ${imgTagKey} upgrading ${vuln.packageName} (${vuln.installedVersion} -> ${minFixed}) to resolve ${vuln.id}`
            : `# No package patch available for ${vuln.id}; apply adjacent virtual-patch cuts.`,
          reason: `${wNode.kind} ${wNode.namespace}/${wNode.name} runs ${vuln.packageName}@${vuln.installedVersion} affected by exploitable ${vuln.id} (CVSS ${vuln.cvssScore ?? 'N/A'}${vuln.inKev ? ', KEV' : ''}).`,
          sourceFile: vuln.sourceFile,
          sourceLine: 1,
          resourceRef: `ContainerImage/${imgTagKey}`,
          cutCategory: 'software-patch',
          patchAvailable,
          isVirtualPatch: false,
          cveId: vuln.id.toUpperCase(),
          inKev: Boolean(vuln.inKev),
          epss: vuln.epssScore,
          cvss: vuln.cvssScore,
        });
      }
    }

    // --- Serial AND-Gate 2: Cluster-Pod-Network Admission/Controller RCE (CVE-2025-1974 Resolution C6) ---
    if (clusterNetRceVulns.length > 0 && !ctx?.webhookPort8443Isolated) {
      const clusterNetId = 'entry:cluster-pod-network';
      ensureNode({
        id: clusterNetId,
        label: 'EntryPoint',
        kind: 'ClusterNetwork',
        name: 'Cluster Pod Network',
        namespace: 'cluster',
        tierZero: false,
        isEntryPoint: true,
        internetExposed: false,
        riskScore: 70,
        summary: 'Any compromised pod inside the Kubernetes cluster pod network (flat SDN)',
        sourceFile: wNode.sourceFile,
        sourceLine: wNode.sourceLine,
        metadata: { external: true, clusterPodNetwork: true },
      });

      const webhookGateId = `gate:webhook/${wNode.namespace}/${wNode.name}`;
      ensureNode({
        id: webhookGateId,
        label: 'ExposureGate',
        kind: 'WebhookExposureGate',
        name: `Admission Webhook :8443 (${wNode.namespace}/${wNode.name})`,
        namespace: wNode.namespace,
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 92,
        summary: `Unisolated controller/admission webhook endpoint (:8443) on ${wNode.namespace}/${wNode.name}`,
        sourceFile: wNode.sourceFile,
        sourceLine: wNode.sourceLine,
        metadata: { targetWorkloadId: wNode.id, gateType: 'cluster-webhook-8443' },
      });

      addAttackEdge({
        from: clusterNetId,
        to: webhookGateId,
        kind: 'EXPOSES_WORKLOAD',
        cutId: `vpatch:netpol:${wNode.namespace}/${wNode.name}:8443`,
        remediable: true,
        remediationKind: 'apply-network-policy',
        remediationTitle: `Isolate ${wNode.namespace}/${wNode.name} admission webhook :8443 with NetworkPolicy`,
        remediationSummary: `Restricts port 8443 ingress on ${wNode.namespace}/${wNode.name} exclusively to kube-apiserver, virtually patching cluster-network RCEs like CVE-2025-1974.`,
        remediationPatch: `# Apply NetworkPolicy in namespace ${wNode.namespace} isolating port 8443 on ${wNode.name} to kube-apiserver CIDR only`,
        reason: `Controller ${wNode.namespace}/${wNode.name} exposes admission webhook (:8443) to all cluster pods without NetworkPolicy isolation.`,
        sourceFile: wNode.sourceFile,
        sourceLine: wNode.sourceLine,
        resourceRef: `${wNode.kind}/${wNode.namespace}/${wNode.name}`,
        cutCategory: 'virtual-patch',
        isVirtualPatch: true,
        remediationCost: 4.0,
      });

      for (const { vuln, imgRef } of clusterNetRceVulns) {
        const patchAvailable =
          vuln.fixedVersions.length > 0 &&
          vuln.vendorStatus !== 'will_not_fix' &&
          vuln.vendorStatus !== 'end_of_life';
        const minFixed = vuln.fixedVersions[0] ?? '';
        const imgTagKey = imgRef.canonicalTagKey ?? imgRef.repoKey;
        const cutId = patchAvailable
          ? `pkg-upgrade:${imgTagKey}:${vuln.packageName}@${minFixed}`
          : `zeroday:${vuln.id.toUpperCase()}:${wNode.id}`;

        addAttackEdge({
          from: webhookGateId,
          to: wNode.id,
          kind: 'CVE_CLUSTER_NETWORK_RCE',
          cutId,
          remediable: patchAvailable,
          remediationKind: patchAvailable ? 'upgrade-package' : 'none',
          remediationTitle: patchAvailable
            ? `Upgrade ${vuln.packageName} to ${minFixed} in ${imgTagKey} (${vuln.id})`
            : `Zero-Day Cluster-Network RCE ${vuln.id} (isolate webhook :8443 via NetworkPolicy)`,
          remediationSummary: patchAvailable
            ? `Upgrading ${vuln.packageName} to ${minFixed} patches ${vuln.id} on ${wNode.namespace}/${wNode.name}.`
            : `No fix available for ${vuln.id}; apply NetworkPolicy on port 8443 or disable the validating admission webhook.`,
          remediationPatch: patchAvailable
            ? `# Upgrade ${imgTagKey} (${vuln.packageName} -> ${minFixed}) to patch ${vuln.id}`
            : `# No upstream patch for ${vuln.id}; apply vpatch:netpol:${wNode.namespace}/${wNode.name}:8443`,
          reason: `${wNode.namespace}/${wNode.name} is vulnerable to cluster-network RCE ${vuln.id} (CVSS ${vuln.cvssScore ?? 'N/A'}).`,
          sourceFile: vuln.sourceFile,
          sourceLine: 1,
          resourceRef: `ContainerImage/${imgTagKey}`,
          cutCategory: 'software-patch',
          patchAvailable,
          isVirtualPatch: false,
          cveId: vuln.id.toUpperCase(),
          inKev: Boolean(vuln.inKev),
          epss: vuln.epssScore,
          cvss: vuln.cvssScore,
        });
      }
    }

    // --- Serial AND-Gate 3: Container Escape CVE ∧ Seccomp / MAC Containment Gate ---
    if (containerEscapeVulns.length > 0) {
      const targetNodeIds = nodesForWorkload.get(wNode.id) ?? (allNodeIds.length > 0 ? [allNodeIds[0]] : []);
      for (const { vuln, imgRef } of containerEscapeVulns) {
        const curated = offlineIntel.curatedIntel.get(vuln.id.toUpperCase());
        const seccompMitigable = curated?.seccompMitigable ?? true;

        // Zero-FP precondition: seccomp RuntimeDefault + drop ALL + non-root mitigates syscall-based kernel escapes
        if (
          seccompMitigable &&
          ctx?.hasSeccompRuntimeDefault === true &&
          ctx?.dropsAllCaps === true &&
          ctx?.runsAsNonRoot === true
        ) {
          continue;
        }

        if (targetNodeIds.length === 0) continue;

        const patchAvailable =
          vuln.fixedVersions.length > 0 &&
          vuln.vendorStatus !== 'will_not_fix' &&
          vuln.vendorStatus !== 'end_of_life';
        const minFixed = vuln.fixedVersions[0] ?? '';
        const rtGateId = `gate:rt/${wNode.id}`;

        ensureNode({
          id: rtGateId,
          label: 'RuntimeGate',
          kind: 'RuntimeGate',
          name: `RuntimeGate (${wNode.namespace}/${wNode.name})`,
          namespace: wNode.namespace,
          tierZero: false,
          isEntryPoint: false,
          internetExposed: false,
          riskScore: 88,
          summary: `Serial AND-gate: Container escape CVE ∧ missing Seccomp/MAC containment on ${wNode.namespace}/${wNode.name}`,
          sourceFile: wNode.sourceFile,
          sourceLine: wNode.sourceLine,
          metadata: { targetWorkloadId: wNode.id, seccompMitigable },
        });

        const imgTagKey = imgRef.canonicalTagKey ?? imgRef.repoKey;
        const escapeCutId = patchAvailable
          ? `node-upgrade:${targetNodeIds[0].replace(/^node:/, '')}:${vuln.packageName}@${minFixed}`
          : `zeroday:${vuln.id.toUpperCase()}:${wNode.id}`;

        // Hop 1: wl -[:CVE_CONTAINER_ESCAPE]-> gate:rt/<wl>
        addAttackEdge({
          from: wNode.id,
          to: rtGateId,
          kind: 'CVE_CONTAINER_ESCAPE',
          cutId: escapeCutId,
          remediable: patchAvailable,
          remediationKind: patchAvailable ? 'upgrade-node-runtime' : 'none',
          remediationTitle: patchAvailable
            ? `Upgrade ${vuln.packageName} to ${minFixed} to patch container escape ${vuln.id}`
            : `Zero-Day Container Escape ${vuln.id} in ${vuln.packageName} (enforce Seccomp/MAC virtual patch)`,
          remediationSummary: patchAvailable
            ? `Patching ${vuln.packageName} (${vuln.installedVersion} -> ${minFixed}) closes container breakout ${vuln.id}.`
            : `No runtime/kernel patch available for ${vuln.id}; enforce Seccomp RuntimeDefault / AppArmor / UserNS virtual patch.`,
          remediationPatch: patchAvailable
            ? `# Upgrade node runtime/kernel package ${vuln.packageName} -> ${minFixed} (or rebuild ${imgTagKey}) for ${vuln.id}`
            : `# Zero-day ${vuln.id}; enforce seccompProfile.type=RuntimeDefault and drop ALL capabilities on ${wNode.namespace}/${wNode.name}`,
          reason: `${wNode.kind} ${wNode.namespace}/${wNode.name} is exposed to container escape ${vuln.id} (${vuln.packageName}@${vuln.installedVersion}).`,
          sourceFile: vuln.sourceFile,
          sourceLine: 1,
          resourceRef: `ContainerImage/${imgTagKey}`,
          cutCategory: 'software-patch',
          patchAvailable,
          isVirtualPatch: false,
          cveId: vuln.id.toUpperCase(),
          inKev: Boolean(vuln.inKev),
          epss: vuln.epssScore,
          cvss: vuln.cvssScore,
        });

        // Hop 2: gate:rt/<wl> -[:RUNTIME_MAC_BYPASS]-> node
        for (const nodeId of targetNodeIds) {
          addAttackEdge({
            from: rtGateId,
            to: nodeId,
            kind: 'RUNTIME_MAC_BYPASS',
            cutId: `vpatch:seccomp-mac:${wNode.namespace}/${wNode.name}`,
            remediable: true,
            remediationKind: 'enforce-runtime-mac',
            remediationTitle: `Enforce Seccomp RuntimeDefault + drop ALL caps on ${wNode.namespace}/${wNode.name}`,
            remediationSummary: `Applying seccompProfile.type: RuntimeDefault, runAsNonRoot: true, and capabilities.drop: ["ALL"] virtually patches container escape path to ${nodeId}.`,
            remediationPatch: `# In ${wNode.sourceFile}:${wNode.sourceLine} (${wNode.kind}/${wNode.name})\nsecurityContext:\n  runAsNonRoot: true\n  allowPrivilegeEscalation: false\n  seccompProfile:\n    type: RuntimeDefault\n  capabilities:\n    drop: ["ALL"]`,
            reason: `${wNode.kind} ${wNode.namespace}/${wNode.name} lacks strict Seccomp/MAC/non-root containment against runtime/kernel escape to ${nodeId}.`,
            sourceFile: wNode.sourceFile,
            sourceLine: wNode.sourceLine,
            resourceRef: `${wNode.kind}/${wNode.namespace}/${wNode.name}`,
            cutCategory: 'virtual-patch',
            isVirtualPatch: true,
            remediationCost: 4.0,
          });
        }
      }
    }

    // --- Direct Edge 4: SSRF to Cloud Instance Metadata (IMDS) ---
    if (ssrfImdsVulns.length > 0 && ctx?.nodeInstanceProfileArn && !ctx.imdsv2HopLimit1) {
      const cloudId = `cloud:${ctx.nodeInstanceProfileArn}`;
      const shortRole = ctx.nodeInstanceProfileArn.split('/').pop() ?? ctx.nodeInstanceProfileArn;
      ensureNode({
        id: cloudId,
        label: 'CloudRole',
        kind: 'AWSRole',
        name: shortRole,
        namespace: 'aws',
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 75,
        summary: `Cloud IAM AWS role ${shortRole} (node IMDS instance profile)`,
        sourceFile: wNode.sourceFile,
        sourceLine: wNode.sourceLine,
        metadata: { arn: ctx.nodeInstanceProfileArn, provider: 'aws' },
      });

      for (const { vuln, imgRef } of ssrfImdsVulns) {
        const patchAvailable =
          vuln.fixedVersions.length > 0 &&
          vuln.vendorStatus !== 'will_not_fix' &&
          vuln.vendorStatus !== 'end_of_life';
        const minFixed = vuln.fixedVersions[0] ?? '';
        const imgTagKey = imgRef.canonicalTagKey ?? imgRef.repoKey;
        const cutId = patchAvailable
          ? `pkg-upgrade:${imgTagKey}:${vuln.packageName}@${minFixed}`
          : `vpatch:imds:${wNode.namespace}/${wNode.name}`;

        addAttackEdge({
          from: wNode.id,
          to: cloudId,
          kind: 'CVE_EXPLOIT_SSRF_IMDS',
          cutId,
          remediable: true,
          remediationKind: patchAvailable ? 'upgrade-package' : 'harden-workload',
          remediationTitle: patchAvailable
            ? `Upgrade ${vuln.packageName} to ${minFixed} (or enforce IMDSv2 hop-limit=1) for ${vuln.id}`
            : `Enforce IMDSv2 HttpPutResponseHopLimit=1 on node hosting ${wNode.namespace}/${wNode.name}`,
          remediationSummary: `Blocks SSRF (${vuln.id}) credential exfiltration of node instance profile ${shortRole}.`,
          remediationPatch: `# Enforce IMDSv2 hop-limit=1 on EC2 node group and upgrade ${vuln.packageName} -> ${minFixed || 'patched'}`,
          reason: `${wNode.namespace}/${wNode.name} has SSRF ${vuln.id} (CWE-918) without IMDSv2 hop-limit=1 protection.`,
          sourceFile: vuln.sourceFile,
          sourceLine: 1,
          resourceRef: `${wNode.kind}/${wNode.namespace}/${wNode.name}`,
          cutCategory: patchAvailable ? 'software-patch' : 'virtual-patch',
          patchAvailable,
          isVirtualPatch: !patchAvailable,
          cveId: vuln.id.toUpperCase(),
          inKev: Boolean(vuln.inKev),
          epss: vuln.epssScore,
          cvss: vuln.cvssScore,
        });
      }
    }
  }

  const finalEdges = edgesToRemove.size > 0 ? edges.filter((e) => !edgesToRemove.has(e.id)) : edges;
  const finalNodes = [...nodeMap.values()];

  const sbomGraph: SbomInventoryGraph = {
    nodes: [...sbomNodeMap.values()],
    edges: [...sbomEdgeMap.values()],
    stats: sbomStats,
  };

  return {
    ...graph,
    nodes: finalNodes,
    edges: finalEdges,
    stats: {
      ...graph.stats,
      internetExposedCount: finalNodes.filter(
        (n) => (n.internetExposed || n.metadata.hasPublicIngress === true) && n.label === 'Workload'
      ).length,
    },
    warnings,
    sbomGraph,
  };
}
