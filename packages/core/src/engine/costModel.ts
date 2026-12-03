import type {
  CostAwareAuditOptions,
  CutCategory,
  CutCostSpec,
  GraphEdge,
  GraphNode,
  RemediationKind,
  RuntimeTelemetrySummary,
  Severity,
} from '../model/types.js';
import {
  computeActiveIncidentMultiplier,
  computeTrafficCostAdjustment,
} from './ebpfFusion.js';

/**
 * Default operational disruption cost per remediation kind (lower = safer / lower-downtime).
 * Zero-day / non-remediable edges resolve to Infinity, forcing the solver to find compensating
 * virtual patches (NetworkPolicy, PSA, Seccomp/MAC, RBAC narrowing, automount disable).
 */
export const DEFAULT_REMEDIATION_BASE_COSTS: Record<RemediationKind | 'none', number> = {
  'disable-automount': 1.5,
  'remove-binding': 2.0,
  'narrow-role-rule': 2.0,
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
  'upgrade-base-image': 6.0,
  'harden-workload': 6.0,
  'least-privilege-cloud-iam': 6.0,
  'upgrade-node-runtime': 10.0,
  'restrict-ingress': 30.0,
  'isolate-node': 40.0,
  none: Number.POSITIVE_INFINITY,
};

/**
 * Default operational lead-time duration in hours per remediation kind
 * (used by KubeCut v3 Anytime Risk-Integral Sequencer to minimize cumulative Risk-Exposure Hours).
 */
export const DEFAULT_REMEDIATION_DURATION_HOURS: Record<RemediationKind | 'none', number> = {
  'apply-network-policy': 0.5,
  'apply-istio-authz': 0.5,
  'enforce-istio-mtls': 1.0,
  'apply-cilium-l7-policy': 0.5,
  'remove-binding': 1.0,
  'narrow-role-rule': 1.5,
  'disable-automount': 1.5,
  'pin-irsa-trust': 2.0,
  'pin-cicd-oidc': 2.0,
  'pin-wif-condition': 2.0,
  'harden-cicd': 2.0,
  'harden-gitops': 2.0,
  'harden-cloud-data': 2.0,
  'enforce-idp-mfa': 1.5,
  'restrict-cloud-scp-boundary': 2.0,
  'enforce-psa': 3.0,
  'enforce-runtime-mac': 3.0,
  'code-refactor-vuln-call': 4.0,
  'least-privilege-cloud-iam': 4.0,
  'harden-workload': 6.0,
  'upgrade-package': 8.0,
  'upgrade-base-image': 12.0,
  'restrict-ingress': 16.0,
  'upgrade-node-runtime': 24.0,
  'isolate-node': 24.0,
  none: 48.0,
};

export const DEFAULT_RISK_WEIGHTS = {
  internetKevToxic: 100,
  internetToxic: 25,
  cicdSupplyChain: 40,
  internalCritical: 5,
  internalHigh: 2,
  internalMedium: 1,
} as const;

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const VIRTUAL_PATCH_KINDS = new Set<RemediationKind | 'none'>([
  'apply-network-policy',
  'enforce-runtime-mac',
  'enforce-psa',
  'apply-istio-authz',
  'apply-cilium-l7-policy',
]);

const SOFTWARE_PATCH_KINDS = new Set<RemediationKind | 'none'>([
  'upgrade-package',
  'upgrade-base-image',
  'upgrade-node-runtime',
]);

const MAJOR_SEMVER_RE = /\b(\d+)\.\d+\.\d+[^0-9]+(?:->|to|=>)\s*(\d+)\.\d+\.\d+/i;

/**
 * Infers the semantic CutCategory of an attack edge when not explicitly stamped.
 */
export function inferCutCategory(edge: GraphEdge): CutCategory {
  if (edge.cutCategory) return edge.cutCategory;
  if (
    edge.remediationKind === 'code-refactor-vuln-call' ||
    edge.cutId.startsWith('code-refactor:')
  ) {
    return 'code-refactor';
  }
  if (
    edge.remediationKind === 'apply-istio-authz' ||
    edge.remediationKind === 'enforce-istio-mtls' ||
    edge.remediationKind === 'apply-cilium-l7-policy' ||
    edge.layer === 'mesh'
  ) {
    return 'mesh-policy';
  }
  if (
    edge.isVirtualPatch ||
    VIRTUAL_PATCH_KINDS.has(edge.remediationKind) ||
    edge.cutId.startsWith('vpatch:')
  ) {
    return 'virtual-patch';
  }
  if (
    SOFTWARE_PATCH_KINDS.has(edge.remediationKind) ||
    edge.cutId.startsWith('pkg-upgrade:') ||
    edge.cutId.startsWith('image-upgrade:')
  ) {
    return 'software-patch';
  }
  if (
    edge.remediationKind === 'harden-cicd' ||
    edge.remediationKind === 'pin-cicd-oidc' ||
    edge.layer === 'supply-chain'
  ) {
    return 'cicd';
  }
  if (edge.remediationKind === 'harden-gitops' || edge.layer === 'gitops') {
    return 'gitops';
  }
  if (
    edge.remediationKind === 'pin-irsa-trust' ||
    edge.remediationKind === 'pin-wif-condition' ||
    edge.remediationKind === 'least-privilege-cloud-iam' ||
    edge.remediationKind === 'harden-cloud-data' ||
    edge.layer === 'cloud' ||
    edge.layer === 'data'
  ) {
    return 'cloud-iam';
  }
  if (
    edge.remediationKind === 'remove-binding' ||
    edge.remediationKind === 'narrow-role-rule' ||
    edge.layer === 'rbac'
  ) {
    return 'rbac';
  }
  if (edge.remediationKind === 'disable-automount') {
    return 'identity';
  }
  return 'workload';
}

function isMajorBreakingPackageUpgrade(edge: GraphEdge): boolean {
  if (edge.remediationKind !== 'upgrade-package') return false;
  const text = `${edge.remediationTitle} ${edge.remediationSummary}`;
  if (/\bmajor\b|\bbreaking\b/i.test(text)) return true;
  const m = MAJOR_SEMVER_RE.exec(text);
  if (m && Number(m[2]) > Number(m[1])) return true;
  return false;
}

/**
 * Computes cost specifications for every unique `cutId` across the edge set.
 *
 * Cost semantics:
 * - `!remediable` or `patchAvailable === false` (zero-day CVE) -> `effectiveCost = Infinity`.
 * - `options.virtualPatchOnly === true` sets `'software-patch'` cuts to `Infinity`.
 * - `options.costOverrides[cutId]` takes exact precedence (except when non-remediable unless overridden).
 * - Explicit `edge.remediationCost` (finite, >= 0) is honored directly when set on edges.
 * - Default derived costs scale smoothly with dependent blast radius:
 *     `baseCost * (1 + 0.25 * Math.log(1 + blastRadiusCount))`.
 */
export function computeCutCostSpecs(
  edges: Iterable<GraphEdge>,
  options?: CostAwareAuditOptions
): Map<string, CutCostSpec> {
  const grouped = new Map<
    string,
    {
      edges: GraphEdge[];
      affectedAssets: Set<string>;
      anyRemediable: boolean;
      anyPatchUnavailable: boolean;
      anyVirtualPatch: boolean;
      explicitCost?: number;
      sample: GraphEdge;
    }
  >();

  for (const e of edges) {
    let g = grouped.get(e.cutId);
    if (!g) {
      g = {
        edges: [],
        affectedAssets: new Set<string>(),
        anyRemediable: false,
        anyPatchUnavailable: false,
        anyVirtualPatch: false,
        explicitCost: undefined,
        sample: e,
      };
      grouped.set(e.cutId, g);
    }
    g.edges.push(e);
    if (e.from && e.from !== 'entry:internet' && !e.from.startsWith('gate:')) {
      g.affectedAssets.add(e.from);
    }
    if (e.to && !e.to.startsWith('tz:') && !e.to.startsWith('gate:')) {
      g.affectedAssets.add(e.to);
    }
    if (e.remediable) g.anyRemediable = true;
    if (e.patchAvailable === false) g.anyPatchUnavailable = true;
    if (
      e.isVirtualPatch === true ||
      VIRTUAL_PATCH_KINDS.has(e.remediationKind) ||
      e.cutId.startsWith('vpatch:')
    ) {
      g.anyVirtualPatch = true;
    }
    if (
      typeof e.remediationCost === 'number' &&
      !Number.isNaN(e.remediationCost) &&
      e.remediationCost >= 0
    ) {
      if (g.explicitCost === undefined || e.remediationCost > g.explicitCost) {
        g.explicitCost = e.remediationCost;
      }
    }
  }

  const overrides = options?.costOverrides;
  const virtualPatchOnly = Boolean(options?.virtualPatchOnly);
  const specs = new Map<string, CutCostSpec>();

  for (const [cutId, g] of grouped.entries()) {
    const sample = g.sample;
    const remediationKind = sample.remediationKind;
    const cutCategory = inferCutCategory(sample);
    const patchAvailable = !g.anyPatchUnavailable;
    const isVirtualPatch = g.anyVirtualPatch || cutCategory === 'virtual-patch';
    const blastRadiusCount = Math.max(0, g.affectedAssets.size - 1);

    let baseCost =
      g.explicitCost !== undefined
        ? g.explicitCost
        : isMajorBreakingPackageUpgrade(sample)
          ? 14.0
          : (DEFAULT_REMEDIATION_BASE_COSTS[remediationKind] ?? 4.0);

    let effectiveCost: number;
    if (!g.anyRemediable || !patchAvailable) {
      baseCost = Number.POSITIVE_INFINITY;
      effectiveCost = Number.POSITIVE_INFINITY;
    } else if (virtualPatchOnly && cutCategory === 'software-patch') {
      effectiveCost = Number.POSITIVE_INFINITY;
    } else if (overrides && Object.prototype.hasOwnProperty.call(overrides, cutId)) {
      const ov = overrides[cutId];
      effectiveCost =
        typeof ov === 'number' && !Number.isNaN(ov) && ov > 0 ? ov : Number.POSITIVE_INFINITY;
      baseCost = effectiveCost;
    } else if (g.explicitCost !== undefined) {
      effectiveCost = Number.isFinite(g.explicitCost)
        ? Math.max(0.01, g.explicitCost)
        : Number.POSITIVE_INFINITY;
    } else {
      const scale = 1 + 0.25 * Math.log(1 + blastRadiusCount);
      effectiveCost = Number((baseCost * scale).toFixed(4));
    }

    const strictZeroDisruption = Boolean(
      options?.strictZeroDisruption || options?.availabilityRequirement?.strictZeroDisruption
    );
    const maxDisruptedRps =
      options?.availabilityRequirement?.maxDisruptedRps ?? options?.maxDisruptedRps;
    const shouldEvaluateAvailability =
      Boolean(options?.runtimeTelemetry) ||
      strictZeroDisruption ||
      Boolean(options?.availabilityRequirement) ||
      typeof maxDisruptedRps === 'number';

    let disruptedRps: number | undefined;
    let zeroDowntimeVerified: boolean | undefined;
    if (shouldEvaluateAvailability && Number.isFinite(effectiveCost)) {
      const adj = computeTrafficCostAdjustment(
        cutId,
        g.edges,
        effectiveCost,
        options?.runtimeTelemetry,
        maxDisruptedRps,
        {
          strictZeroDisruption,
          availabilityRequirement: options?.availabilityRequirement,
        }
      );
      effectiveCost = adj.adjustedCost;
      disruptedRps = adj.disruptedRps;
      zeroDowntimeVerified = adj.zeroDowntimeVerified;
    }

    specs.set(cutId, {
      cutId,
      remediationKind,
      cutCategory,
      baseCost,
      blastRadiusCount,
      patchAvailable,
      isVirtualPatch,
      effectiveCost,
      durationHours: DEFAULT_REMEDIATION_DURATION_HOURS[remediationKind] ?? 4.0,
      ...(disruptedRps !== undefined ? { disruptedRps } : {}),
      ...(zeroDowntimeVerified !== undefined ? { zeroDowntimeVerified } : {}),
    });
  }

  return specs;
}

export interface RiskWeightPathInput {
  entryId: string;
  targetId: string;
  isToxic: boolean;
  edgeIds: string[];
}

/**
 * Computes the positive risk weight rho(p) for an active (entryId, targetId) attack path,
 * prioritizing Internet+KEV/Zero-Day toxic paths over generic Internet toxic paths,
 * CI/CD supply-chain paths, and internal workload footholds, with optional live Falco/Tetragon
 * active-incident risk multiplier (`3.0x`).
 */
export function computePathRiskWeight(
  path: RiskWeightPathInput,
  edgeCache: Map<string, GraphEdge>,
  nodeCache: Map<string, GraphNode>,
  customWeights?: CostAwareAuditOptions['riskWeights'],
  runtimeTelemetry?: RuntimeTelemetrySummary
): number {
  const w = {
    internetKevToxic: customWeights?.internetKevToxic ?? DEFAULT_RISK_WEIGHTS.internetKevToxic,
    internetToxic: customWeights?.internetToxic ?? DEFAULT_RISK_WEIGHTS.internetToxic,
    cicdSupplyChain: customWeights?.cicdSupplyChain ?? DEFAULT_RISK_WEIGHTS.cicdSupplyChain,
    internalCritical: customWeights?.internalCritical ?? DEFAULT_RISK_WEIGHTS.internalCritical,
    internalHigh: customWeights?.internalHigh ?? DEFAULT_RISK_WEIGHTS.internalHigh,
  };

  const entryNode = nodeCache.get(path.entryId);
  const isExternalEntry =
    path.entryId === 'entry:internet' || Boolean(entryNode?.metadata?.external === true);
  const isInternetToxic =
    path.isToxic || path.entryId === 'entry:internet' || Boolean(entryNode?.internetExposed);

  let hasKevOrZeroDayCve = false;
  let hasCicdOrGitOps = false;
  let maxSevRank = 1;

  for (const eid of path.edgeIds) {
    const e = edgeCache.get(eid);
    if (!e) continue;
    if (
      e.inKev === true ||
      (typeof e.epss === 'number' && e.epss >= 0.7) ||
      (e.patchAvailable === false && e.layer === 'vulnerability') ||
      (e.cveId && e.patchAvailable === false)
    ) {
      hasKevOrZeroDayCve = true;
    }
    if (e.layer === 'supply-chain' || e.layer === 'gitops') {
      hasCicdOrGitOps = true;
    }
    const r = SEVERITY_RANK[e.severity] ?? 1;
    if (r > maxSevRank) maxSevRank = r;
  }

  let baseWeight: number;
  if (isInternetToxic && hasKevOrZeroDayCve) baseWeight = w.internetKevToxic;
  else if (isInternetToxic) baseWeight = w.internetToxic;
  else if (hasCicdOrGitOps || isExternalEntry) baseWeight = w.cicdSupplyChain;
  else if (maxSevRank >= SEVERITY_RANK.CRITICAL) baseWeight = w.internalCritical;
  else if (maxSevRank >= SEVERITY_RANK.HIGH) baseWeight = w.internalHigh;
  else baseWeight = DEFAULT_RISK_WEIGHTS.internalMedium;

  if (runtimeTelemetry) {
    const incidentMult = computeActiveIncidentMultiplier(path.edgeIds, edgeCache, runtimeTelemetry);
    return Number((baseWeight * incidentMult).toFixed(4));
  }
  return baseWeight;
}
