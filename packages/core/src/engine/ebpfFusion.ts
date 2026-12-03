import type {
  AttackPath,
  AvailabilityRequirement,
  AvailabilityStatus,
  AvailabilityVerificationResult,
  CompiledGraph,
  GraphEdge,
  GraphNode,
  RemediationKind,
  RuntimeTelemetrySummary,
  ServiceDependencyEdge,
  WorkloadMeshPosture,
  WorkloadRuntimeProfile,
  ZeroDowntimePlanSummary,
} from '../model/types.js';
import {
  buildUnifiedZeroDowntimeSummary,
  computeTotalClusterLiveRps,
  evaluatePolicyPatchAgainstFlows,
  getFlowRouteRpsEntries,
  getFlowsForWorkload,
  hasClusterTelemetry,
  hasHubbleCoverageForWorkload,
  hasHubbleTelemetry,
  hasTetragonCoverageForWorkload,
  hasTetragonTelemetry,
  matchWorkloadProfile,
  verifyCounterfactualAvailability,
  type PolicyDocInput,
  type TelemetryCoverage,
} from './availabilityVerifier.js';

const ACTIVE_INCIDENT_PRIORITIES = new Set<WorkloadRuntimeProfile['maxAlertPriority']>([
  'CRITICAL',
  'ALERT',
  'EMERGENCY',
]);

const ELEVATED_ALERT_PRIORITIES = new Set<WorkloadRuntimeProfile['maxAlertPriority']>([
  'WARNING',
  'ERROR',
]);

const ROLLING_RESTART_KINDS = new Set<RemediationKind | 'none'>([
  'harden-workload',
  'enforce-runtime-mac',
  'enforce-psa',
  'upgrade-package',
  'upgrade-base-image',
  'code-refactor-vuln-call',
]);

const L7_OR_NETPOL_KINDS = new Set<RemediationKind | 'none'>([
  'apply-istio-authz',
  'apply-cilium-l7-policy',
  'apply-network-policy',
  'enforce-istio-mtls',
]);

export interface CutDisruptedRpsResult {
  disruptedRps: number;
  zeroDowntimeVerified: boolean;
  unusedSurfaceConfirmed: boolean;
  availabilityStatus: AvailabilityStatus;
  telemetryCoverage: TelemetryCoverage;
  unverifiedRollingRestart?: boolean;
  reason: string;
}

export interface TrafficCostAdjustmentOptions {
  strictZeroDisruption?: boolean;
  excludeUnverified?: boolean;
  availabilityRequirement?: AvailabilityRequirement;
}

export interface TrafficCostAdjustmentResult {
  adjustedCost: number;
  disruptedRps: number;
  trafficMultiplier: number;
  runtimeMultiplier: number;
  zeroDowntimeVerified: boolean;
  blockedBySla: boolean;
  feasible: boolean;
  availabilityStatus: AvailabilityStatus;
  telemetryCoverage: TelemetryCoverage;
}

export interface ZeroDowntimePlanSummaryOptions {
  graph?: CompiledGraph;
  nodes?: GraphNode[];
  meshPostures?: Record<string, WorkloadMeshPosture>;
  existingPolicyDocs?: PolicyDocInput[];
  existingNetworkPolicies?: PolicyDocInput[];
  availabilityVerification?: AvailabilityVerificationResult;
  strictZeroDisruption?: boolean;
  maxDisruptedRps?: number;
}

export interface ZeroDowntimePlanSummaryReport
  extends Omit<ZeroDowntimePlanSummary, 'liveRpsPreservedPct'> {
  liveRpsPreservedPct: number | null;
  observedSubsetRpsPreservedPct: number | null;
  telemetryCoverage: TelemetryCoverage;
  availabilityStatus: AvailabilityStatus;
  zeroDowntimeVerified: boolean;
  declaredDependencyBreakageCount: number;
  affectedDependencies: ServiceDependencyEdge[];
  reason: string;
  unverifiedCutsSelected: number;
  disruptiveCutsSelected: number;
}

function extractWorkloadIdsFromEdges(edges: GraphEdge[]): string[] {
  const ids = new Set<string>();
  for (const e of edges) {
    if (e.from.startsWith('wl:')) ids.add(e.from);
    if (e.to.startsWith('wl:')) ids.add(e.to);
  }
  return [...ids];
}

function inferWorkloadIdsFromCutHint(
  cutId: string,
  cutEdges: GraphEdge[],
  telemetry: RuntimeTelemetrySummary
): string[] {
  const out = new Set<string>();
  const allProfiles = Object.values(telemetry.byWorkload);
  const candidates: Array<{ ns: string; name: string }> = [];

  for (const e of cutEdges) {
    if (e.resourceRef) {
      const parts = e.resourceRef.split('/').filter(Boolean);
      if (parts.length >= 3) {
        candidates.push({ ns: parts[1], name: parts[parts.length - 1] });
      }
    }
  }
  const colonParts = cutId.split(':');
  const tail = colonParts[colonParts.length - 1] ?? '';
  if (tail.includes('/')) {
    const segs = tail.split('/').filter(Boolean);
    if (segs.length >= 2) {
      candidates.push({ ns: segs[0], name: segs[segs.length - 1] });
    }
  }

  for (const cand of candidates) {
    for (const p of allProfiles) {
      const pParts = p.workloadId.slice(3).split('/');
      if (pParts.length >= 2 && pParts[0] === cand.ns && pParts[pParts.length - 1] === cand.name) {
        out.add(p.workloadId);
      }
    }
  }
  return [...out];
}

function resolveWorkloadCoverageForEdges(
  cutId: string,
  edges: GraphEdge[],
  telemetry: RuntimeTelemetrySummary
): {
  targetWorkloadIds: string[];
  profiles: WorkloadRuntimeProfile[];
  coverage: TelemetryCoverage;
  coveredCount: number;
} {
  const hasBaseline = hasClusterTelemetry(telemetry);
  let targetWorkloadIds = extractWorkloadIdsFromEdges(edges);
  if (targetWorkloadIds.length === 0) {
    targetWorkloadIds = inferWorkloadIdsFromCutHint(cutId, edges, telemetry);
  }

  const profileMap = new Map<string, WorkloadRuntimeProfile>();
  let coveredCount = 0;

  for (const wlId of targetWorkloadIds) {
    const prof = matchWorkloadProfile(wlId, telemetry);
    if (prof) {
      profileMap.set(prof.workloadId, prof);
      coveredCount++;
    } else if (getFlowsForWorkload(wlId, telemetry, 'any').length > 0) {
      coveredCount++;
    }
  }

  let coverage: TelemetryCoverage;
  if (!hasBaseline) {
    coverage = 'UNOBSERVED';
  } else if (targetWorkloadIds.length === 0) {
    coverage = 'UNOBSERVED';
  } else if (coveredCount === 0) {
    coverage = 'UNOBSERVED';
  } else if (coveredCount === targetWorkloadIds.length) {
    coverage = 'COVERED';
  } else {
    coverage = 'PARTIAL';
  }

  return {
    targetWorkloadIds,
    profiles: [...profileMap.values()],
    coverage,
    coveredCount,
  };
}

function buildObservedDependenciesFromTelemetry(
  targetWorkloadIds: string[],
  telemetry: RuntimeTelemetrySummary
): ServiceDependencyEdge[] {
  const deps: ServiceDependencyEdge[] = [];
  const seenFlows = new Set<string>();

  for (const wlId of targetWorkloadIds) {
    const flows = getFlowsForWorkload(wlId, telemetry, 'any');
    let hasExtFlow = false;
    let hasIntFlow = false;

    for (const flow of flows) {
      if (flow.observedRps <= 0 && flow.forwardedCount <= 0) continue;
      const fKey = `${flow.srcWorkloadId}|${flow.dstWorkloadId}|${flow.dstPort}|${flow.protocol ?? ''}|${flow.direction ?? ''}`;
      if (seenFlows.has(fKey)) continue;
      seenFlows.add(fKey);

      const isKubeApi = flow.dstWorkloadId === 'kube-apiserver' || flow.dstPort === 6443;
      const isImds =
        flow.dstWorkloadId.includes('169.254.169.254') || flow.dstWorkloadId.includes('imds');
      const protocol: ServiceDependencyEdge['protocol'] = isKubeApi
        ? 'KUBE_API'
        : isImds
          ? 'CLOUD_API'
          : flow.protocol === 'UDP'
            ? 'UDP'
            : flow.protocol === 'GRPC'
              ? 'GRPC'
              : flow.protocol === 'HTTP' ||
                  flow.httpMethodsPaths.length > 0 ||
                  flow.dstPort === 80 ||
                  flow.dstPort === 443 ||
                  flow.dstPort === 8080 ||
                  flow.dstPort === 8443
                ? 'HTTP'
                : flow.dstPort === 50051 || flow.dstPort === 9090
                  ? 'GRPC'
                  : 'TCP';
      const direction: 'ingress' | 'egress' =
        flow.direction === 'EGRESS' &&
        flow.srcWorkloadId.startsWith('wl:') &&
        !flow.dstWorkloadId.startsWith('wl:')
          ? 'egress'
          : flow.dstWorkloadId.startsWith('wl:')
            ? 'ingress'
            : 'egress';

      if (flow.srcWorkloadId === 'entry:internet') hasExtFlow = true;
      else if (flow.dstWorkloadId === wlId) hasIntFlow = true;

      const routeEntries = getFlowRouteRpsEntries(flow);
      if (routeEntries.length > 0) {
        for (const entry of routeEntries) {
          deps.push({
            fromId: flow.srcWorkloadId,
            toId: flow.dstWorkloadId,
            protocol,
            port: flow.dstPort || undefined,
            httpPath: entry.route,
            httpMethod: entry.method,
            direction,
            requirement: 'observed',
            source: 'hubble-observed',
            observedRps: entry.rps,
            description: `Hubble observed ${entry.route} (${entry.rps.toFixed(1)} RPS on port ${flow.dstPort})`,
          });
        }
      } else {
        deps.push({
          fromId: flow.srcWorkloadId,
          toId: flow.dstWorkloadId,
          protocol,
          port: flow.dstPort || undefined,
          direction,
          requirement: 'observed',
          source: 'hubble-observed',
          observedRps: Number(flow.observedRps.toFixed(3)),
          description: `Hubble observed ${protocol} flow (${flow.observedRps.toFixed(1)} RPS)`,
        });
      }
    }

    const prof = matchWorkloadProfile(wlId, telemetry);
    if (prof) {
      if (prof.externalIngressRps > 0 && !hasExtFlow) {
        deps.push({
          fromId: 'entry:internet',
          toId: prof.workloadId,
          protocol: 'HTTP',
          direction: 'ingress',
          requirement: 'observed',
          source: 'hubble-observed',
          observedRps: Number(prof.externalIngressRps.toFixed(3)),
          description: `Hubble observed ${prof.externalIngressRps.toFixed(1)} external ingress RPS`,
        });
      }
      if (prof.internalInboundRps > 0 && !hasIntFlow) {
        deps.push({
          fromId: 'cluster:internal',
          toId: prof.workloadId,
          protocol: 'TCP',
          direction: 'ingress',
          requirement: 'observed',
          source: 'hubble-observed',
          observedRps: Number(prof.internalInboundRps.toFixed(3)),
          description: `Hubble observed ${prof.internalInboundRps.toFixed(1)} internal inbound RPS`,
        });
      }
      if (prof.kubeApiRps > 0) {
        deps.push({
          fromId: prof.workloadId,
          toId: 'kube-apiserver',
          protocol: 'KUBE_API',
          port: 6443,
          direction: 'egress',
          requirement: 'observed',
          source: 'hubble-observed',
          observedRps: Number(prof.kubeApiRps.toFixed(3)),
          description: `Hubble observed ${prof.kubeApiRps.toFixed(1)} kube-apiserver RPS`,
        });
      }
    }
  }

  return deps;
}

/**
 * Fuses parsed eBPF runtime telemetry (Hubble flows, Tetragon exec/kprobe, Falco alerts)
 * directly onto a compiled KubeCut graph:
 * - Stamps `observedRps` & `activeAlerts` onto Plane-A `:ATTACK` edges.
 * - Stamps `runtimeLoaded` onto Plane-B `:SbomEntity:Package` nodes using Tetragon binary/lib hints.
 * - Attaches `graph.runtimeTelemetry = telemetry`.
 */
export function fuseRuntimeTelemetry(
  graph: CompiledGraph,
  telemetry: RuntimeTelemetrySummary
): { edgesAnnotated: number; packagesAnnotated: number; activeIncidentWorkloads: number } {
  let edgesAnnotated = 0;
  let packagesAnnotated = 0;

  const flowByPair = new Map<string, number>();
  for (const f of telemetry.flows) {
    const key = `${f.srcWorkloadId}=>${f.dstWorkloadId}`;
    flowByPair.set(key, (flowByPair.get(key) ?? 0) + f.observedRps);
  }

  const getProfile = (assetId: string): WorkloadRuntimeProfile | undefined => {
    if (!assetId.startsWith('wl:')) return telemetry.byWorkload[assetId];
    return matchWorkloadProfile(assetId, telemetry);
  };

  for (const e of graph.edges) {
    let rps = 0;
    let alerts = 0;

    // Direct Hubble flow pair match
    const directFlow = flowByPair.get(`${e.from}=>${e.to}`) ?? 0;
    if (directFlow > 0) rps = Math.max(rps, directFlow);

    const srcProf = getProfile(e.from);
    const dstProf = getProfile(e.to);

    if (
      (e.kind === 'EXPOSES_WORKLOAD' || e.kind === 'ISTIO_GATEWAY_EXPOSE' || e.kind === 'MESH_L7_EXPOSURE_GATE') &&
      dstProf
    ) {
      rps = Math.max(rps, dstProf.externalIngressRps);
    }
    if (e.kind === 'USES_SERVICE_ACCOUNT' && srcProf) {
      rps = Math.max(rps, srcProf.kubeApiRps);
    }

    if (srcProf) alerts += srcProf.activeAlertCount;
    if (dstProf && dstProf !== srcProf) alerts += dstProf.activeAlertCount;

    if (rps > 0 || alerts > 0) {
      e.observedRps = Number(rps.toFixed(3));
      e.activeAlerts = alerts;
      edgesAnnotated++;
    }
  }

  // Annotate Plane-B :Package nodes with Tetragon `runtimeLoaded` evidence
  if (graph.sbomGraph && graph.sbomGraph.nodes.length > 0) {
    const allLoadedHints = new Set<string>();
    for (const p of Object.values(telemetry.byWorkload)) {
      for (const h of p.runtimeLoadedLibraryHints) allLoadedHints.add(h.toLowerCase());
      for (const b of p.executedBinaries) {
        const stem = b.split('/').pop()?.toLowerCase();
        if (stem) allLoadedHints.add(stem);
      }
    }

    if (allLoadedHints.size > 0) {
      for (const n of graph.sbomGraph.nodes) {
        if (n.label !== 'Package') continue;
        const pkgName = (n.name ?? '').toLowerCase();
        const loaded =
          allLoadedHints.has(pkgName) ||
          [...allLoadedHints].some((h) => h.length >= 3 && (pkgName.includes(h) || h.includes(pkgName)));
        n.runtimeLoaded = loaded;
        packagesAnnotated++;
      }
    }
  }

  let activeIncidentWorkloads = 0;
  for (const p of Object.values(telemetry.byWorkload)) {
    if (p.activeAlertCount > 0 && ACTIVE_INCIDENT_PRIORITIES.has(p.maxAlertPriority)) {
      activeIncidentWorkloads++;
    }
  }

  graph.runtimeTelemetry = telemetry;
  return { edgesAnnotated, packagesAnnotated, activeIncidentWorkloads };
}

/**
 * Computes exact live production RPS disrupted (`disruptedRps`) and honest 4-valued
 * `availabilityStatus` (`VERIFIED` | `OBSERVED_SAFE` | `DISRUPTIVE` | `UNVERIFIED`)
 * if remediation `cutId` is applied, grounded in Cilium Hubble flow rates + Cilium Tetragon
 * SA-token / process observations. Never certifies zero-downtime without telemetry coverage.
 */
export function computeCutDisruptedRps(
  cutId: string,
  cutEdges: GraphEdge[],
  telemetry: RuntimeTelemetrySummary
): CutDisruptedRpsResult {
  const hasHubble = hasHubbleTelemetry(telemetry);
  const hasTetragon = hasTetragonTelemetry(telemetry);
  const hasBaseline = hasClusterTelemetry(telemetry);

  if (cutEdges.length === 0) {
    return {
      disruptedRps: 0,
      zeroDowntimeVerified: false,
      unusedSurfaceConfirmed: false,
      availabilityStatus: 'UNVERIFIED',
      telemetryCoverage: hasBaseline ? 'PARTIAL' : 'UNOBSERVED',
      reason: 'No edges associated with cut.',
    };
  }

  const sample = cutEdges.find((e) => e.remediable) ?? cutEdges[0];
  const kind = sample.remediationKind;
  const { targetWorkloadIds, profiles, coverage, coveredCount } = resolveWorkloadCoverageForEdges(
    cutId,
    cutEdges,
    telemetry
  );
  const hasTelemetryCoverage = coverage === 'COVERED' && coveredCount > 0;

  // 1. Precision L7 / NetworkPolicy Virtual Patches (Istio AuthorizationPolicy / Cilium L7 / K8s NetPol / Istio mTLS)
  // NEVER unconditionally return zeroDowntimeVerified: true without scoped Hubble telemetry coverage!
  if (L7_OR_NETPOL_KINDS.has(kind)) {
    const hubbleCoveredCount = targetWorkloadIds.filter((wlId) =>
      hasHubbleCoverageForWorkload(wlId, telemetry, 'any')
    ).length;
    const hubbleCoverage: TelemetryCoverage =
      !hasHubble || targetWorkloadIds.length === 0 || hubbleCoveredCount === 0
        ? 'UNOBSERVED'
        : hubbleCoveredCount === targetWorkloadIds.length
          ? 'COVERED'
          : 'PARTIAL';

    if (!hasHubble || hubbleCoverage !== 'COVERED') {
      return {
        disruptedRps: 0,
        zeroDowntimeVerified: false,
        unusedSurfaceConfirmed: false,
        availabilityStatus: 'UNVERIFIED',
        telemetryCoverage: hubbleCoverage,
        reason: !hasHubble
          ? 'Hubble flow telemetry unavailable (0 Hubble events parsed); L7/NetworkPolicy allowlist cannot be verified zero-downtime.'
          : 'Target workload(s) lack complete Hubble telemetry coverage; L7/NetworkPolicy allowlist is unverified.',
      };
    }

    const observedDeps = buildObservedDependenciesFromTelemetry(targetWorkloadIds, telemetry);
    const patchEval = evaluatePolicyPatchAgainstFlows(
      sample.remediationPatch,
      cutId,
      kind as RemediationKind,
      new Set(targetWorkloadIds),
      observedDeps,
      hasHubble,
      hubbleCoverage,
      { telemetry }
    );

    if (patchEval.status === 'DISRUPTIVE') {
      return {
        disruptedRps: patchEval.disruptedRps,
        zeroDowntimeVerified: false,
        unusedSurfaceConfirmed: false,
        availabilityStatus: 'DISRUPTIVE',
        telemetryCoverage: 'COVERED',
        reason: patchEval.reason,
      };
    }

    if (patchEval.status === 'VERIFIED' || patchEval.status === 'OBSERVED_SAFE') {
      return {
        disruptedRps: 0,
        zeroDowntimeVerified: true,
        unusedSurfaceConfirmed: true,
        availabilityStatus: patchEval.status,
        telemetryCoverage: 'COVERED',
        reason: patchEval.reason,
      };
    }

    return {
      disruptedRps: 0,
      zeroDowntimeVerified: false,
      unusedSurfaceConfirmed: false,
      availabilityStatus: 'UNVERIFIED',
      telemetryCoverage: 'PARTIAL',
      reason: patchEval.reason,
    };
  }

  // 2. Ingress / Gateway / LoadBalancer removal -> disrupts ALL external ingress RPS!
  if (kind === 'restrict-ingress') {
    const inboundCoveredCount = targetWorkloadIds.filter((wlId) =>
      hasHubbleCoverageForWorkload(wlId, telemetry, 'inbound')
    ).length;
    const inboundCov: TelemetryCoverage =
      !hasHubble || targetWorkloadIds.length === 0 || inboundCoveredCount === 0
        ? 'UNOBSERVED'
        : inboundCoveredCount === targetWorkloadIds.length
          ? 'COVERED'
          : 'PARTIAL';

    let rps = 0;
    for (const wlId of targetWorkloadIds) {
      const prof = matchWorkloadProfile(wlId, telemetry);
      const extFlows = getFlowsForWorkload(wlId, telemetry, 'inbound')
        .filter((f) => f.srcWorkloadId === 'entry:internet')
        .reduce((s, f) => s + f.observedRps, 0);
      rps += Math.max(prof?.externalIngressRps ?? 0, extFlows);
    }
    if (rps === 0) {
      for (const e of cutEdges) {
        if (typeof e.observedRps === 'number' && e.observedRps > 0) {
          rps += e.observedRps;
        }
      }
    }
    const roundedRps = Number(rps.toFixed(3));
    if (roundedRps > 0) {
      return {
        disruptedRps: roundedRps,
        zeroDowntimeVerified: false,
        unusedSurfaceConfirmed: false,
        availabilityStatus: 'DISRUPTIVE',
        telemetryCoverage: inboundCov,
        reason: `Removing public ingress disrupts ${roundedRps.toFixed(1)} live external RPS observed by Hubble.`,
      };
    }
    if (hasHubble && inboundCov === 'COVERED') {
      return {
        disruptedRps: 0,
        zeroDowntimeVerified: true,
        unusedSurfaceConfirmed: true,
        availabilityStatus: 'OBSERVED_SAFE',
        telemetryCoverage: 'COVERED',
        reason: 'Hubble telemetry covers target workload(s) and observed 0 external ingress RPS.',
      };
    }
    return {
      disruptedRps: 0,
      zeroDowntimeVerified: false,
      unusedSurfaceConfirmed: false,
      availabilityStatus: 'UNVERIFIED',
      telemetryCoverage: inboundCov,
      reason: 'No Hubble external-ingress telemetry covering target workload(s); ingress removal impact is unverified.',
    };
  }

  // 3. Disable automountServiceAccountToken -> 0 RPS iff telemetry confirms SA token never read & kubeApiRps === 0!
  if (kind === 'disable-automount') {
    let apiRps = 0;
    let tokenRead = false;
    for (const wlId of targetWorkloadIds) {
      const prof = matchWorkloadProfile(wlId, telemetry);
      const flowApi = getFlowsForWorkload(wlId, telemetry, 'outbound')
        .filter((f) => f.dstWorkloadId === 'kube-apiserver' || f.dstPort === 6443)
        .reduce((s, f) => s + f.observedRps, 0);
      apiRps += Math.max(prof?.kubeApiRps ?? 0, flowApi);
      if (prof?.saTokenReadObserved) tokenRead = true;
    }
    if (tokenRead || apiRps > 0) {
      const disrupted = Math.max(10, apiRps);
      return {
        disruptedRps: Number(disrupted.toFixed(3)),
        zeroDowntimeVerified: false,
        unusedSurfaceConfirmed: false,
        availabilityStatus: 'DISRUPTIVE',
        telemetryCoverage: hasBaseline ? coverage : 'UNOBSERVED',
        reason: `Tetragon/Hubble observed active SA token / kube-apiserver usage (${apiRps.toFixed(1)} RPS).`,
      };
    }
    const saCoveredCount = targetWorkloadIds.filter(
      (wlId) =>
        hasTetragonCoverageForWorkload(wlId, telemetry) ||
        hasHubbleCoverageForWorkload(wlId, telemetry, 'outbound')
    ).length;
    const saCov: TelemetryCoverage =
      !hasBaseline || targetWorkloadIds.length === 0 || saCoveredCount === 0
        ? 'UNOBSERVED'
        : saCoveredCount === targetWorkloadIds.length
          ? 'COVERED'
          : 'PARTIAL';

    if (saCov === 'COVERED') {
      return {
        disruptedRps: 0,
        zeroDowntimeVerified: true,
        unusedSurfaceConfirmed: true,
        availabilityStatus: 'OBSERVED_SAFE',
        telemetryCoverage: 'COVERED',
        reason: hasTetragon
          ? 'Tetragon proved 0 SA token reads and Hubble proved 0 kube-apiserver calls (zero-downtime safe).'
          : 'Outbound Hubble telemetry covers target workload(s) and observed 0 kube-apiserver calls.',
      };
    }
    return {
      disruptedRps: 0,
      zeroDowntimeVerified: false,
      unusedSurfaceConfirmed: false,
      availabilityStatus: 'UNVERIFIED',
      telemetryCoverage: saCov,
      reason: 'No Tetragon/outbound-Hubble telemetry covering target workload(s); SA token dependency is unverified.',
    };
  }

  // 4. RBAC cuts (`remove-binding` / `narrow-role-rule`)
  // NEVER return zeroDowntimeVerified: true when no telemetry exists!
  if (kind === 'remove-binding' || kind === 'narrow-role-rule') {
    const rbacProfiles = new Map<string, WorkloadRuntimeProfile>();
    for (const p of profiles) rbacProfiles.set(p.workloadId, p);

    for (const e of cutEdges) {
      if (e.from.startsWith('sa:')) {
        const saParts = e.from.slice(3).split('/');
        const ns = saParts[0];
        const saName = saParts[1]?.replace(/-sa$/, '');
        for (const p of Object.values(telemetry.byWorkload)) {
          if (p.workloadId.startsWith(`wl:${ns}/`) && saName && p.workloadId.includes(saName)) {
            rbacProfiles.set(p.workloadId, p);
          }
        }
      }
    }

    let apiRps = 0;
    for (const p of rbacProfiles.values()) {
      const flowApi = getFlowsForWorkload(p.workloadId, telemetry, 'outbound')
        .filter((f) => f.dstWorkloadId === 'kube-apiserver' || f.dstPort === 6443)
        .reduce((s, f) => s + f.observedRps, 0);
      apiRps += Math.max(p.kubeApiRps, flowApi);
    }
    const roundedApiRps = Number(apiRps.toFixed(3));

    if (roundedApiRps > 0) {
      return {
        disruptedRps: roundedApiRps,
        zeroDowntimeVerified: false,
        unusedSurfaceConfirmed: false,
        availabilityStatus: 'DISRUPTIVE',
        telemetryCoverage: hasBaseline && rbacProfiles.size > 0 ? 'COVERED' : 'UNOBSERVED',
        reason: `Bound identity has ${roundedApiRps.toFixed(1)} observed kube-apiserver RPS.`,
      };
    }

    if (!hasBaseline) {
      return {
        disruptedRps: 0,
        zeroDowntimeVerified: false,
        unusedSurfaceConfirmed: false,
        availabilityStatus: 'UNVERIFIED',
        telemetryCoverage: 'UNOBSERVED',
        reason: 'No Hubble/Tetragon telemetry parsed; RBAC kube-apiserver dependency is unverified.',
      };
    }

    if (rbacProfiles.size === 0) {
      return {
        disruptedRps: 0,
        zeroDowntimeVerified: false,
        unusedSurfaceConfirmed: false,
        availabilityStatus: 'UNVERIFIED',
        telemetryCoverage: 'UNOBSERVED',
        reason: 'Bound ServiceAccount / Role has no matched workload in telemetry; RBAC cut is unverified.',
      };
    }

    return {
      disruptedRps: 0,
      zeroDowntimeVerified: true,
      unusedSurfaceConfirmed: true,
      availabilityStatus: 'OBSERVED_SAFE',
      telemetryCoverage: 'COVERED',
      reason: '0 observed kube-apiserver calls over telemetry window for covered bound workload(s) (zero-downtime RBAC cut).',
    };
  }

  // 5. Node drain / runtime upgrade -> impacts all workloads on cluster/node
  if (kind === 'isolate-node' || kind === 'upgrade-node-runtime') {
    const nodeProfiles = profiles;
    let rps = 0;
    for (const p of nodeProfiles) {
      rps += p.externalIngressRps + p.internalInboundRps;
    }
    const roundedRps = Number(rps.toFixed(3));

    if (roundedRps > 0) {
      return {
        disruptedRps: roundedRps,
        zeroDowntimeVerified: false,
        unusedSurfaceConfirmed: false,
        availabilityStatus: 'DISRUPTIVE',
        telemetryCoverage: hasBaseline ? coverage : 'UNOBSERVED',
        reason: `Node isolation / runtime upgrade impacts ${roundedRps.toFixed(1)} live RPS.`,
      };
    }

    if (!hasBaseline || targetWorkloadIds.length === 0 || coverage !== 'COVERED') {
      return {
        disruptedRps: 0,
        zeroDowntimeVerified: false,
        unusedSurfaceConfirmed: false,
        availabilityStatus: 'UNVERIFIED',
        telemetryCoverage: targetWorkloadIds.length === 0 ? 'UNOBSERVED' : coverage,
        reason: 'No Hubble/Tetragon telemetry covering hosted workloads; node isolation / upgrade impact is unverified.',
      };
    }

    return {
      disruptedRps: 0,
      zeroDowntimeVerified: true,
      unusedSurfaceConfirmed: false,
      availabilityStatus: 'OBSERVED_SAFE',
      telemetryCoverage: 'COVERED',
      reason: 'Hubble telemetry covers hosted workloads and observed 0 live RPS.',
    };
  }

  // 6. Workload rolling restart (harden-workload, enforce-runtime-mac, enforce-psa, upgrade-package/image, code-refactor)
  // NEVER blindly guess a fixed 5% traffic loss without rollout/replica/PDB metadata!
  if (ROLLING_RESTART_KINDS.has(kind)) {
    const inboundCoveredCount = targetWorkloadIds.filter((wlId) =>
      hasHubbleCoverageForWorkload(wlId, telemetry, 'inbound')
    ).length;
    const inboundCov: TelemetryCoverage =
      !hasHubble || targetWorkloadIds.length === 0 || inboundCoveredCount === 0
        ? 'UNOBSERVED'
        : inboundCoveredCount === targetWorkloadIds.length
          ? 'COVERED'
          : 'PARTIAL';

    let totalWlRps = 0;
    for (const wlId of targetWorkloadIds) {
      const prof = matchWorkloadProfile(wlId, telemetry);
      const inboundFlowRps = getFlowsForWorkload(wlId, telemetry, 'inbound').reduce(
        (s, f) => s + f.observedRps,
        0
      );
      totalWlRps += Math.max(
        (prof?.externalIngressRps ?? 0) + (prof?.internalInboundRps ?? 0),
        inboundFlowRps
      );
    }

    if (totalWlRps > 0) {
      return {
        disruptedRps: 0,
        zeroDowntimeVerified: false,
        unusedSurfaceConfirmed: false,
        availabilityStatus: 'UNVERIFIED',
        telemetryCoverage: inboundCov,
        unverifiedRollingRestart: true,
        reason: `Rolling pod restart on live workload (${totalWlRps.toFixed(1)} observed RPS) lacks multi-replica / maxSurge / PDB / readinessProbe evidence; availability is UNVERIFIED.`,
      };
    }

    if (!hasHubble || inboundCov !== 'COVERED') {
      return {
        disruptedRps: 0,
        zeroDowntimeVerified: false,
        unusedSurfaceConfirmed: false,
        availabilityStatus: 'UNVERIFIED',
        telemetryCoverage: inboundCov,
        unverifiedRollingRestart: true,
        reason: 'Rolling pod restart availability is UNVERIFIED: target workload(s) lack complete inbound Hubble telemetry coverage.',
      };
    }

    return {
      disruptedRps: 0,
      zeroDowntimeVerified: true,
      unusedSurfaceConfirmed: false,
      availabilityStatus: 'OBSERVED_SAFE',
      telemetryCoverage: 'COVERED',
      reason: 'Hubble telemetry covers target workload(s) and observed 0 inbound RPS during telemetry window.',
    };
  }

  // 7. Default control-plane / IAM / CI-CD / GitOps fallback
  // NEVER return zeroDowntimeVerified: true when target workload scope is empty or uncovered!
  if (!hasBaseline || targetWorkloadIds.length === 0 || !hasTelemetryCoverage) {
    return {
      disruptedRps: 0,
      zeroDowntimeVerified: false,
      unusedSurfaceConfirmed: false,
      availabilityStatus: 'UNVERIFIED',
      telemetryCoverage: targetWorkloadIds.length === 0 ? 'UNOBSERVED' : coverage,
      reason:
        !hasBaseline
          ? 'No Hubble/Tetragon baseline telemetry parsed; control-plane / IAM / CI-CD cut availability is unverified.'
          : 'Control-plane / IAM / CI-CD cut lacks scoped target workload telemetry coverage; availability is unverified.',
    };
  }

  return {
    disruptedRps: 0,
    zeroDowntimeVerified: true,
    unusedSurfaceConfirmed: true,
    availabilityStatus: 'VERIFIED',
    telemetryCoverage: 'COVERED',
    reason: 'Control-plane / IAM / CI-CD cut with scoped target workload telemetry coverage and 0 direct datapath disruption.',
  };
}

/**
 * Applies KubeCut v3's Zero-Downtime Traffic-Safe cost adjustment:
 *   `effectiveCost = baseEffectiveCost * Phi_traffic(disruptedRps) * Phi_runtime(unused)`
 *
 * - Soft mode: `Phi_traffic = 1 + 2.0 * ln(1 + rps) + 0.5 * min(100, rps / 100)`
 *   (e.g., 4,200 live RPS `restrict-ingress` jumps from `30.0 -> 1,160.8`!).
 * - Hard Zero-Downtime SLA (`maxDisruptedRps !== undefined`, e.g., `0`):
 *   any cut with `disruptedRps > maxDisruptedRps` resolves to `Infinity` (`blockedBySla = true`, `feasible = false`).
 * - Strict Zero-Disruption (`options.strictZeroDisruption === true`, or `maxDisruptedRps === 0 && options.excludeUnverified === true`):
 *   `UNVERIFIED` cuts (including missing/empty telemetry) ALSO resolve to `Infinity` (`blockedBySla = true`, `feasible = false`)
 *   so missing telemetry can NEVER bypass a strict zero-disruption constraint.
 * - Tetragon/Hubble unused-capability bonus (`Phi_runtime = 0.65`) actively rewards cuts empirically
 *   verified to disrupt 0 live RPS / 0 SA token reads!
 */
export function computeTrafficCostAdjustment(
  cutId: string,
  cutEdges: GraphEdge[],
  baseEffectiveCost: number,
  telemetry?: RuntimeTelemetrySummary,
  maxDisruptedRps?: number,
  options?: TrafficCostAdjustmentOptions
): TrafficCostAdjustmentResult {
  const effectiveMaxRps =
    options?.availabilityRequirement?.maxDisruptedRps ?? maxDisruptedRps;
  const strictExcludeUnverified = Boolean(
    options?.strictZeroDisruption ||
      options?.availabilityRequirement?.strictZeroDisruption ||
      (effectiveMaxRps === 0 && options?.excludeUnverified) ||
      options?.excludeUnverified
  );

  if (!Number.isFinite(baseEffectiveCost)) {
    return {
      adjustedCost: baseEffectiveCost,
      disruptedRps: 0,
      trafficMultiplier: 1.0,
      runtimeMultiplier: 1.0,
      zeroDowntimeVerified: false,
      blockedBySla: false,
      feasible: false,
      availabilityStatus: 'UNVERIFIED',
      telemetryCoverage: 'UNOBSERVED',
    };
  }

  if (!telemetry) {
    if (strictExcludeUnverified) {
      return {
        adjustedCost: Number.POSITIVE_INFINITY,
        disruptedRps: 0,
        trafficMultiplier: Number.POSITIVE_INFINITY,
        runtimeMultiplier: 1.0,
        zeroDowntimeVerified: false,
        blockedBySla: true,
        feasible: false,
        availabilityStatus: 'UNVERIFIED',
        telemetryCoverage: 'UNOBSERVED',
      };
    }
    return {
      adjustedCost: baseEffectiveCost,
      disruptedRps: 0,
      trafficMultiplier: 1.0,
      runtimeMultiplier: 1.0,
      zeroDowntimeVerified: false,
      blockedBySla: false,
      feasible: true,
      availabilityStatus: 'UNVERIFIED',
      telemetryCoverage: 'UNOBSERVED',
    };
  }

  const {
    disruptedRps,
    zeroDowntimeVerified,
    unusedSurfaceConfirmed,
    availabilityStatus,
    telemetryCoverage,
  } = computeCutDisruptedRps(cutId, cutEdges, telemetry);

  const violatesRpsBudget =
    (typeof effectiveMaxRps === 'number' && disruptedRps > effectiveMaxRps) ||
    (effectiveMaxRps === 0 && availabilityStatus === 'DISRUPTIVE');
  const violatesStrictVerification =
    strictExcludeUnverified &&
    (availabilityStatus === 'UNVERIFIED' ||
      availabilityStatus === 'DISRUPTIVE' ||
      !zeroDowntimeVerified);

  if (violatesRpsBudget || violatesStrictVerification) {
    return {
      adjustedCost: Number.POSITIVE_INFINITY,
      disruptedRps,
      trafficMultiplier: Number.POSITIVE_INFINITY,
      runtimeMultiplier: 1.0,
      zeroDowntimeVerified: false,
      blockedBySla: true,
      feasible: false,
      availabilityStatus,
      telemetryCoverage,
    };
  }

  const trafficMultiplier =
    disruptedRps > 0
      ? Number((1 + 2.0 * Math.log(1 + disruptedRps) + 0.5 * Math.min(100, disruptedRps / 100)).toFixed(4))
      : 1.0;

  const runtimeMultiplier =
    disruptedRps === 0 && unusedSurfaceConfirmed && zeroDowntimeVerified ? 0.65 : 1.0;
  const adjustedCost = Number((baseEffectiveCost * trafficMultiplier * runtimeMultiplier).toFixed(4));

  return {
    adjustedCost,
    disruptedRps,
    trafficMultiplier,
    runtimeMultiplier,
    zeroDowntimeVerified,
    blockedBySla: false,
    feasible: true,
    availabilityStatus,
    telemetryCoverage,
  };
}

/**
 * Computes the active-exploitation incident risk multiplier for an attack path:
 * - `3.0x` when any workload on the path has a Falco `CRITICAL | ALERT | EMERGENCY` alert
 *   or a Tetragon kernel-escape (`commit_creds`/`nsenter`/`SIGKILL`) anomaly!
 * - `1.5x` when any workload has a `WARNING | ERROR` runtime alert.
 * - `1.0x` otherwise.
 */
export function computeActiveIncidentMultiplier(
  pathEdgeIds: string[],
  edgeCache: Map<string, GraphEdge>,
  telemetry?: RuntimeTelemetrySummary
): number {
  if (!telemetry) return 1.0;

  let mult = 1.0;
  for (const eid of pathEdgeIds) {
    const e = edgeCache.get(eid);
    if (!e) continue;
    for (const endpoint of [e.from, e.to]) {
      const prof = telemetry.byWorkload[endpoint];
      if (!prof || prof.activeAlertCount === 0) continue;
      if (ACTIVE_INCIDENT_PRIORITIES.has(prof.maxAlertPriority)) {
        return 3.0;
      }
      if (ELEVATED_ALERT_PRIORITIES.has(prof.maxAlertPriority)) {
        mult = Math.max(mult, 1.5);
      }
    }
    if ((e.activeAlerts ?? 0) > 0) {
      mult = Math.max(mult, 1.5);
    }
  }
  return mult;
}

/**
 * Summarizes live production traffic preservation and counterfactual availability across a
 * selected remediation plan, deriving authoritative verdicts from `verifyCounterfactualAvailability`
 * whenever `options.availabilityVerification`, `options.graph`, `options.nodes`, or
 * `options.meshPostures` is supplied.
 *
 * CRITICAL INVARIANTS:
 * - Measured traffic preservation (`liveRpsPreservedPct`) is kept strictly separate from
 *   `declaredDependencyBreakageCount`, `availabilityStatus`, and `zeroDowntimeVerified`.
 * - Empty/infeasible plans (`selectedSteps.length === 0` with `unremediablePairIds.length > 0`)
 *   NEVER report `availabilityStatus = 'VERIFIED'`, `zeroDowntimeVerified = true`, or `liveRpsPreservedPct = 100`.
 * - `OBSERVED_SAFE` is NEVER promoted to `zeroDowntimeVerified = true`: `zeroDowntimeVerified` is `true`
 *   ONLY when `availabilityStatus === 'VERIFIED'` AND `declaredDependencyBreakageCount === 0` AND
 *   `disruptedRpsTotal === 0` AND `unremediablePairIds.length === 0`.
 * - Whenever `unverifiedCutsSelected > 0` OR `telemetryCoverage !== 'COVERED'` OR `totalClusterLiveRps <= 0`
 *   OR telemetry is absent, whole-plan `liveRpsPreservedPct` MUST be `null`.
 */
export function computeZeroDowntimePlanSummary(
  selectedSteps: Array<{ cutId: string }>,
  allEdges: GraphEdge[],
  telemetry?: RuntimeTelemetrySummary,
  unremediablePairIds: string[] = [],
  paths: AttackPath[] = [],
  options?: ZeroDowntimePlanSummaryOptions
): ZeroDowntimePlanSummaryReport {
  const uniqueUnremediable = [...new Set(unremediablePairIds)];
  const edgeCache = new Map<string, GraphEdge>(allEdges.map((e) => [e.id, e]));
  let activeIncidentPathsPrioritized = 0;
  if (telemetry) {
    for (const p of paths) {
      const eids = p.steps.map((s) => s.edgeId);
      if (computeActiveIncidentMultiplier(eids, edgeCache, telemetry) >= 1.5) {
        activeIncidentPathsPrioritized++;
      }
    }
  }

  // Unified counterfactual availability path whenever verification result or graph context is supplied
  if (
    options?.availabilityVerification ||
    options?.graph ||
    options?.nodes ||
    options?.meshPostures
  ) {
    let evalGraph: CompiledGraph | undefined = options.graph;
    if (!evalGraph && (options.nodes || options.meshPostures)) {
      const nodes = options.nodes ?? [];
      evalGraph = {
        name: 'plan-eval',
        nodes,
        edges: allEdges,
        stats: {
          resourcesParsed: nodes.length,
          namespaces: 0,
          workloads: nodes.filter((n) => n.label === 'Workload').length,
          principals: 0,
          roles: 0,
          secrets: 0,
          cloudRoles: 0,
          tierZeroCount: nodes.filter((n) => n.tierZero).length,
          internetExposedCount: nodes.filter((n) => n.internetExposed).length,
          parseMs: 0,
          compileMs: 0,
        },
        warnings: [],
        ...(options.meshPostures ? { meshPostures: options.meshPostures } : {}),
      };
    } else if (evalGraph) {
      evalGraph = {
        ...evalGraph,
        edges: evalGraph.edges.length > 0 ? evalGraph.edges : allEdges,
        ...(options.meshPostures
          ? { meshPostures: { ...(evalGraph.meshPostures ?? {}), ...options.meshPostures } }
          : {}),
      };
    }

    const verOptions = {
      strictZeroDisruption: options.strictZeroDisruption,
      maxDisruptedRps: options.maxDisruptedRps,
      existingPolicyDocs: options.existingPolicyDocs,
      existingNetworkPolicies: options.existingNetworkPolicies,
    };

    const availVer =
      options.availabilityVerification ??
      verifyCounterfactualAvailability(
        evalGraph!,
        selectedSteps.map((s) => s.cutId),
        telemetry,
        verOptions
      );

    let zeroDowntimeCutsSelected = 0;
    let unverifiedCutsSelected = 0;
    let disruptiveCutsSelected = 0;

    if (selectedSteps.length === 1) {
      if (availVer.status === 'DISRUPTIVE') disruptiveCutsSelected = 1;
      else if (availVer.status === 'UNVERIFIED') unverifiedCutsSelected = 1;
      else zeroDowntimeCutsSelected = 1;
    } else if (selectedSteps.length > 1 && evalGraph) {
      for (const st of selectedSteps) {
        const single = verifyCounterfactualAvailability(evalGraph, [st.cutId], telemetry, verOptions);
        if (single.status === 'DISRUPTIVE') disruptiveCutsSelected++;
        else if (single.status === 'UNVERIFIED') unverifiedCutsSelected++;
        else zeroDowntimeCutsSelected++;
      }
      if (availVer.status === 'DISRUPTIVE' && disruptiveCutsSelected === 0) {
        disruptiveCutsSelected = selectedSteps.length;
        zeroDowntimeCutsSelected = 0;
      } else if (availVer.status === 'UNVERIFIED' && unverifiedCutsSelected === 0) {
        unverifiedCutsSelected = 1;
      }
    } else if (selectedSteps.length > 1) {
      if (availVer.status === 'DISRUPTIVE') disruptiveCutsSelected = selectedSteps.length;
      else if (availVer.status === 'UNVERIFIED') unverifiedCutsSelected = selectedSteps.length;
      else zeroDowntimeCutsSelected = selectedSteps.length;
    }

    return buildUnifiedZeroDowntimeSummary({
      availabilityVerification: availVer,
      telemetry,
      selectedSteps,
      unremediablePairIds: uniqueUnremediable,
      activeIncidentPathsPrioritized,
      zeroDowntimeCutsSelected,
      unverifiedCutsSelected,
      disruptiveCutsSelected,
    });
  }

  const hasBaseline = hasClusterTelemetry(telemetry);
  const totalClusterLiveRps = computeTotalClusterLiveRps(telemetry);
  const isEmptyInfeasiblePlan = selectedSteps.length === 0 && uniqueUnremediable.length > 0;

  if (!telemetry || !hasBaseline) {
    return {
      totalClusterLiveRps,
      disruptedRpsTotal: 0,
      liveRpsPreservedPct: null,
      observedSubsetRpsPreservedPct: null,
      zeroDowntimeCutsSelected: 0,
      unverifiedCutsSelected: selectedSteps.length,
      disruptiveCutsSelected: 0,
      telemetryCoverage: 'UNOBSERVED',
      availabilityStatus: 'UNVERIFIED',
      zeroDowntimeVerified: false,
      declaredDependencyBreakageCount: 0,
      affectedDependencies: [],
      reason: isEmptyInfeasiblePlan
        ? `No runtime telemetry observed and remediation plan is empty while ${uniqueUnremediable.length} attack path pair(s) remain unremediated.`
        : 'No Hubble/Tetragon runtime telemetry observed; remediation plan availability is UNVERIFIED.',
      maintenanceWindowRequiredPairIds: uniqueUnremediable,
      activeIncidentPathsPrioritized,
    };
  }

  if (isEmptyInfeasiblePlan) {
    return {
      totalClusterLiveRps,
      disruptedRpsTotal: 0,
      liveRpsPreservedPct: null,
      observedSubsetRpsPreservedPct: null,
      zeroDowntimeCutsSelected: 0,
      unverifiedCutsSelected: 0,
      disruptiveCutsSelected: 0,
      telemetryCoverage: 'COVERED',
      availabilityStatus: 'UNVERIFIED',
      zeroDowntimeVerified: false,
      declaredDependencyBreakageCount: 0,
      affectedDependencies: [],
      reason: `Remediation plan is empty while ${uniqueUnremediable.length} attack path pair(s) remain unremediated; zero-downtime remediation not achieved.`,
      maintenanceWindowRequiredPairIds: uniqueUnremediable,
      activeIncidentPathsPrioritized,
    };
  }

  const edgesByCut = new Map<string, GraphEdge[]>();
  for (const e of allEdges) {
    let list = edgesByCut.get(e.cutId);
    if (!list) {
      list = [];
      edgesByCut.set(e.cutId, list);
    }
    list.push(e);
  }

  // Deduplicate disrupted RPS across selected steps targeting the same workload/channel
  const disruptedByTargetKey = new Map<string, number>();
  let zeroDowntimeCutsSelected = 0;
  let unverifiedCutsSelected = 0;
  let disruptiveCutsSelected = 0;
  let allStepsVerified = selectedSteps.length > 0;
  let allStepsCovered = true;
  let anyStepCovered = false;

  for (const st of selectedSteps) {
    const cEdges = edgesByCut.get(st.cutId) ?? [];
    const evalRes = computeCutDisruptedRps(st.cutId, cEdges, telemetry);

    if (evalRes.disruptedRps > 0) {
      const wlIds = extractWorkloadIdsFromEdges(cEdges);
      const sampleKind = (cEdges.find((e) => e.remediable) ?? cEdges[0])?.remediationKind;
      const channel =
        sampleKind === 'disable-automount' ||
        sampleKind === 'remove-binding' ||
        sampleKind === 'narrow-role-rule'
          ? 'kube-api'
          : 'dataplane';
      const targetKey =
        wlIds.length > 0
          ? `${wlIds.sort().join(',')}|${channel}`
          : st.cutId;
      disruptedByTargetKey.set(
        targetKey,
        Math.max(disruptedByTargetKey.get(targetKey) ?? 0, evalRes.disruptedRps)
      );
    }

    if (evalRes.telemetryCoverage === 'COVERED') {
      anyStepCovered = true;
    } else if (evalRes.telemetryCoverage === 'PARTIAL') {
      anyStepCovered = true;
      allStepsCovered = false;
    } else {
      allStepsCovered = false;
    }

    if (evalRes.availabilityStatus === 'DISRUPTIVE') {
      disruptiveCutsSelected++;
      allStepsVerified = false;
    } else if (evalRes.availabilityStatus === 'UNVERIFIED') {
      unverifiedCutsSelected++;
      allStepsVerified = false;
    } else if (evalRes.zeroDowntimeVerified) {
      zeroDowntimeCutsSelected++;
      if (evalRes.availabilityStatus !== 'VERIFIED') {
        allStepsVerified = false;
      }
    } else {
      allStepsVerified = false;
    }
  }

  let disruptedRpsTotal = 0;
  for (const rps of disruptedByTargetKey.values()) {
    disruptedRpsTotal += rps;
  }
  disruptedRpsTotal = Number(disruptedRpsTotal.toFixed(3));

  const telemetryCoverage: TelemetryCoverage =
    selectedSteps.length === 0
      ? 'COVERED'
      : allStepsCovered
        ? 'COVERED'
        : anyStepCovered
          ? 'PARTIAL'
          : 'UNOBSERVED';

  const availabilityStatus: AvailabilityStatus =
    disruptiveCutsSelected > 0 || disruptedRpsTotal > 0
      ? 'DISRUPTIVE'
      : unverifiedCutsSelected > 0
        ? 'UNVERIFIED'
        : selectedSteps.length === 0 || allStepsVerified
          ? 'VERIFIED'
          : 'OBSERVED_SAFE';

  // CRITICAL: NEVER promote OBSERVED_SAFE to zeroDowntimeVerified: true!
  const zeroDowntimeVerified =
    hasBaseline &&
    availabilityStatus === 'VERIFIED' &&
    disruptedRpsTotal === 0 &&
    uniqueUnremediable.length === 0 &&
    unverifiedCutsSelected === 0 &&
    disruptiveCutsSelected === 0;

  const observedSubsetRpsPreservedPct: number | null =
    hasBaseline && totalClusterLiveRps > 0 && (anyStepCovered || selectedSteps.length === 0)
      ? Number(
          (
            (Math.max(0, totalClusterLiveRps - disruptedRpsTotal) / totalClusterLiveRps) *
            100
          ).toFixed(2)
        )
      : null;

  // CRITICAL: Whole-plan liveRpsPreservedPct is STRICTLY null whenever ANY step is unverified,
  // coverage is not COVERED, or totalClusterLiveRps <= 0!
  const liveRpsPreservedPct: number | null =
    !hasBaseline ||
    unverifiedCutsSelected > 0 ||
    telemetryCoverage !== 'COVERED' ||
    totalClusterLiveRps <= 0
      ? null
      : Number(
          (
            (Math.max(0, totalClusterLiveRps - disruptedRpsTotal) / totalClusterLiveRps) *
            100
          ).toFixed(2)
        );

  const reason =
    availabilityStatus === 'DISRUPTIVE'
      ? `${disruptiveCutsSelected}/${selectedSteps.length} cut(s) disrupt ${disruptedRpsTotal.toFixed(1)} live RPS.`
      : availabilityStatus === 'UNVERIFIED'
        ? `${unverifiedCutsSelected}/${selectedSteps.length} cut(s) lack complete telemetry verification (${telemetryCoverage} coverage).`
        : availabilityStatus === 'VERIFIED'
          ? `All ${selectedSteps.length} cut(s) VERIFIED zero-downtime (${telemetryCoverage} telemetry, 0 disrupted RPS).`
          : `All ${selectedSteps.length} cut(s) OBSERVED_SAFE (${telemetryCoverage} telemetry, 0 disrupted RPS observed; not formally verified against declared dependencies).`;

  return {
    totalClusterLiveRps,
    disruptedRpsTotal,
    liveRpsPreservedPct,
    observedSubsetRpsPreservedPct,
    zeroDowntimeCutsSelected,
    unverifiedCutsSelected,
    disruptiveCutsSelected,
    telemetryCoverage,
    availabilityStatus,
    zeroDowntimeVerified,
    declaredDependencyBreakageCount: 0,
    affectedDependencies: [],
    reason,
    maintenanceWindowRequiredPairIds: uniqueUnremediable,
    activeIncidentPathsPrioritized,
  };
}
