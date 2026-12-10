import type {
  AnytimeSequenceComparison,
  AnytimeSequenceStep,
  CostAwareAuditOptions,
  CostAwareMinimalCutStep,
  CutDurationSpec,
  GraphEdge,
  GraphNode,
  MinimalCutStep,
  RemediationKind,
  Severity,
} from '../model/types.js';
import { computePathRiskWeight, DEFAULT_REMEDIATION_DURATION_HOURS } from './costModel.js';
import {
  computeExactUnboundedReachability,
  isEdgeRemovedByCuts,
} from './unboundedReachability.js';

export type AnytimeSequenceRiskModel = 'exact' | 'surrogate';

export interface AnytimeSequenceReport extends AnytimeSequenceComparison {
  /** `'exact'` when evaluated against a live graph subset-risk oracle, `'surrogate'` when using additive/inferred deltas. */
  riskModel: AnytimeSequenceRiskModel;
}

export type SequenceableCutStep = (MinimalCutStep | CostAwareMinimalCutStep) & {
  durationHours?: number;
  cvss?: number;
  severity?: Severity;
};

export interface AnytimeSequencerOptions {
  /**
   * Optional exact subset residual-risk oracle R(S) for non-additive / parallel-bypass graphs.
   * Receives the set of cutIds applied so far and returns the exact remaining cluster risk >= 0.
   */
  evaluateSubsetRisk?: (appliedCutIds: ReadonlySet<string>) => number;
  /**
   * Optional explicit prerequisite map (cutId -> cutIds that must complete before cutId's
   * marginal risk drop materializes, e.g., parallel bypass partner cuts).
   */
  prerequisitesByCutId?: Record<string, string[]>;
  /** Optional explicit CVSS scores (0..10) per cutId for the naive CVSS-first baseline. */
  cvssByCutId?: Record<string, number>;
  /** Optional explicit severities per cutId for baseline tie-breaking. */
  severityByCutId?: Record<string, Severity>;
  /** Threshold for exact Held-Karp subset DP (default 12; capped at 14 for <= 16,384 states). */
  exactDpMaxSteps?: number;
}

/**
 * Scanner-default CVSS proxy priority used when explicit CVSS scores are absent:
 * traditional scanners triage CVE/image/package/runtime vulnerabilities first (CVSS 9.8),
 * before operational IAM/RBAC/NetworkPolicy misconfigurations (CVSS 7.0-8.5).
 */
const SCANNER_CVSS_PROXY: Record<RemediationKind | 'none', number> = {
  'upgrade-package': 9.8,
  'upgrade-base-image': 9.8,
  'upgrade-node-runtime': 9.6,
  'code-refactor-vuln-call': 9.4,
  'harden-workload': 9.0,
  'isolate-node': 8.8,
  'enforce-runtime-mac': 8.5,
  'least-privilege-cloud-iam': 8.4,
  'harden-gitops': 8.3,
  'harden-cicd': 8.2,
  'harden-cloud-data': 8.2,
  'enforce-idp-mfa': 8.1,
  'restrict-cloud-scp-boundary': 8.2,
  'narrow-role-rule': 8.0,
  'remove-binding': 7.9,
  'pin-irsa-trust': 7.8,
  'pin-cicd-oidc': 7.8,
  'pin-wif-condition': 7.8,
  'enforce-psa': 7.6,
  'enforce-istio-mtls': 7.5,
  'restrict-ingress': 7.4,
  'apply-istio-authz': 7.3,
  'apply-cilium-l7-policy': 7.2,
  'apply-network-policy': 7.1,
  'disable-automount': 6.8,
  none: 5.0,
};

const SEVERITY_PROXY_CVSS: Record<Severity, number> = {
  CRITICAL: 9.5,
  HIGH: 8.0,
  MEDIUM: 5.5,
  LOW: 3.0,
};

interface NormalizedStep {
  index: number;
  cutId: string;
  title: string;
  remediationKind: RemediationKind | 'none';
  durationHours: number;
  rawPathsBroken: number;
  rawRiskEliminated: number;
  cvssScore: number;
  originalOrder: number;
}

function resolveDuration(
  step: SequenceableCutStep,
  durationMap: Map<string, CutDurationSpec>
): number {
  const spec = durationMap.get(step.cutId);
  if (spec && Number.isFinite(spec.durationHours) && spec.durationHours > 0) {
    return spec.durationHours;
  }
  if (typeof step.durationHours === 'number' && Number.isFinite(step.durationHours) && step.durationHours > 0) {
    return step.durationHours;
  }
  const kind = spec?.remediationKind ?? step.remediationKind;
  const fallback = DEFAULT_REMEDIATION_DURATION_HOURS[kind] ?? 1.0;
  return fallback > 0 ? fallback : 1.0;
}

function resolveCvssProxy(
  step: SequenceableCutStep,
  options?: AnytimeSequencerOptions
): number {
  const explicit = options?.cvssByCutId?.[step.cutId] ?? step.cvss;
  if (typeof explicit === 'number' && Number.isFinite(explicit)) return explicit;
  const sev = options?.severityByCutId?.[step.cutId] ?? step.severity;
  const kindProxy = SCANNER_CVSS_PROXY[step.remediationKind] ?? 7.5;
  if (sev) {
    return Math.max(kindProxy, SEVERITY_PROXY_CVSS[sev]);
  }
  return kindProxy;
}

/**
 * Ensures any prerequisite chain stays ordered before its dependent step when
 * constructing baseline permutations (topological preservation).
 */
function repairPrerequisiteOrder(
  proposedOrder: number[],
  prereqsByIdx: number[][]
): number[] {
  const placed = new Set<number>();
  const result: number[] = [];

  const placeWithPrereqs = (idx: number, visiting: Set<number>): void => {
    if (placed.has(idx) || visiting.has(idx)) return;
    visiting.add(idx);
    for (const pre of prereqsByIdx[idx]) {
      if (!placed.has(pre)) {
        placeWithPrereqs(pre, visiting);
      }
    }
    visiting.delete(idx);
    if (!placed.has(idx)) {
      placed.add(idx);
      result.push(idx);
    }
  };

  for (const idx of proposedOrder) {
    placeWithPrereqs(idx, new Set());
  }
  return result;
}

/**
 * Sequences a remediation cut plan to minimize the **Anytime Risk-Exposure Integral**
 * $\int_0^T R(t)\,dt = \sum_{k=1}^m d_{\pi(k)} \cdot R(P_{k-1})$ (Risk-Exposure Hours).
 *
 * - For `|steps| <= 12` (configurable via `exactDpMaxSteps`): runs **Exact Held-Karp
 *   Subset Dynamic Programming** (`algorithm: 'held-karp-exact'`) finding the provably
 *   globally optimal schedule over all `m!` permutations, including coupled parallel-bypass
 *   diamonds and arbitrary non-additive risk oracles.
 * - For `|steps| > 12`: runs **Atomic-Bundle Smith's Rule ($\Delta R_k / \Delta t_k$)**
 *   with 2-step parallel bundle lookahead and exact **adjacent-swap 2-opt polish**
 *   (`algorithm: 'smith-greedy'`).
 */
export function sequenceAnytimeRiskIntegral(
  steps: SequenceableCutStep[],
  totalRiskBefore: number,
  durationSpecs?: CutDurationSpec[] | Map<string, CutDurationSpec>,
  options?: AnytimeSequencerOptions
): AnytimeSequenceReport {
  const start = performance.now();
  const safeTotalRisk = Math.max(0, Number.isFinite(totalRiskBefore) ? totalRiskBefore : 0);
  const riskModel: AnytimeSequenceRiskModel = options?.evaluateSubsetRisk ? 'exact' : 'surrogate';

  if (steps.length === 0) {
    return {
      totalRiskBefore: Number(safeTotalRisk.toFixed(4)),
      totalDurationHours: 0,
      optimalRiskHours: 0,
      naiveCvssRiskHours: 0,
      edgeGreedyRiskHours: 0,
      riskHoursSavedVsCvssPct: 0,
      riskHoursSavedVsGreedyPct: 0,
      riskHoursSavedPct: 0,
      algorithm: 'held-karp-exact',
      riskModel,
      orderedSteps: [],
      elapsedMs: Number((performance.now() - start).toFixed(3)),
    };
  }

  const durationMap = new Map<string, CutDurationSpec>();
  if (durationSpecs instanceof Map) {
    for (const [k, v] of durationSpecs.entries()) durationMap.set(k, v);
  } else if (Array.isArray(durationSpecs)) {
    for (const spec of durationSpecs) durationMap.set(spec.cutId, spec);
  }

  // Normalize step risk deltas (supporting both CostAwareMinimalCutStep and plain MinimalCutStep)
  const hasExplicitRisk = steps.some(
    (s) =>
      'riskEliminatedThisStep' in s &&
      typeof (s as CostAwareMinimalCutStep).riskEliminatedThisStep === 'number'
  );
  const sumPaths = steps.reduce((acc, s) => acc + Math.max(0, s.pathsBrokenThisStep), 0);

  const norm: NormalizedStep[] = steps.map((s, idx) => {
    let rawRisk = 0;
    if (
      hasExplicitRisk &&
      'riskEliminatedThisStep' in s &&
      typeof (s as CostAwareMinimalCutStep).riskEliminatedThisStep === 'number'
    ) {
      rawRisk = Math.max(0, (s as CostAwareMinimalCutStep).riskEliminatedThisStep);
    } else if (sumPaths > 0) {
      rawRisk = (Math.max(0, s.pathsBrokenThisStep) / sumPaths) * safeTotalRisk;
    } else {
      rawRisk = safeTotalRisk / steps.length;
    }
    return {
      index: idx,
      cutId: s.cutId,
      title: s.title,
      remediationKind: s.remediationKind,
      durationHours: resolveDuration(s, durationMap),
      rawPathsBroken: Math.max(0, s.pathsBrokenThisStep),
      rawRiskEliminated: rawRisk,
      cvssScore: resolveCvssProxy(s, options),
      originalOrder: idx,
    };
  });

  const m = norm.length;
  const cutIdToIdx = new Map<string, number>();
  for (const s of norm) cutIdToIdx.set(s.cutId, s.index);

  // Build prerequisite edges (explicit OR inferred from 0-gain setup steps preceding a positive-gain step)
  const prereqsByIdx: number[][] = Array.from({ length: m }, () => []);
  if (options?.prerequisitesByCutId) {
    for (const [cid, preList] of Object.entries(options.prerequisitesByCutId)) {
      const targetIdx = cutIdToIdx.get(cid);
      if (targetIdx === undefined) continue;
      for (const preCid of preList) {
        const preIdx = cutIdToIdx.get(preCid);
        if (preIdx !== undefined && preIdx !== targetIdx && !prereqsByIdx[targetIdx].includes(preIdx)) {
          prereqsByIdx[targetIdx].push(preIdx);
        }
      }
    }
  } else if (!options?.evaluateSubsetRisk) {
    // Infer parallel-bypass barrier coupling: consecutive 0-gain setup steps feed the next >0-gain step
    let pendingZeroGain: number[] = [];
    for (let i = 0; i < m; i++) {
      if (norm[i].rawRiskEliminated <= 1e-12 && norm[i].rawPathsBroken === 0) {
        pendingZeroGain.push(i);
      } else {
        if (pendingZeroGain.length > 0) {
          prereqsByIdx[i].push(...pendingZeroGain);
          pendingZeroGain = [];
        }
      }
    }
  }

  // Exact subset residual risk function R(appliedIndices)
  const evalResidualRisk = (applied: ReadonlySet<number>): number => {
    if (options?.evaluateSubsetRisk) {
      const idSet = new Set<string>();
      for (const idx of applied) idSet.add(norm[idx].cutId);
      const r = options.evaluateSubsetRisk(idSet);
      return Math.max(0, Number.isFinite(r) ? r : 0);
    }
    let eliminated = 0;
    for (const idx of applied) {
      const prereqs = prereqsByIdx[idx];
      let ready = true;
      for (let p = 0; p < prereqs.length; p++) {
        if (!applied.has(prereqs[p])) {
          ready = false;
          break;
        }
      }
      if (ready) {
        eliminated += norm[idx].rawRiskEliminated;
      }
    }
    return Math.max(0, safeTotalRisk - eliminated);
  };

  const evaluateOrder = (
    order: number[]
  ): { totalRiskHours: number; trace: AnytimeSequenceStep[] } => {
    const applied = new Set<number>();
    let curRisk = evalResidualRisk(applied);
    let cumHours = 0;
    let totalRiskHours = 0;
    const trace: AnytimeSequenceStep[] = [];

    for (let k = 0; k < order.length; k++) {
      const s = norm[order[k]];
      const riskBefore = curRisk;
      const segment = s.durationHours * riskBefore;
      totalRiskHours += segment;
      cumHours += s.durationHours;

      applied.add(s.index);
      const riskAfter = evalResidualRisk(applied);
      const riskEliminated = Math.max(0, riskBefore - riskAfter);
      curRisk = riskAfter;

      trace.push({
        order: k + 1,
        cutId: s.cutId,
        title: s.title,
        durationHours: Number(s.durationHours.toFixed(4)),
        cumulativeHours: Number(cumHours.toFixed(4)),
        riskBefore: Number(riskBefore.toFixed(4)),
        riskAfter: Number(riskAfter.toFixed(4)),
        riskEliminated: Number(riskEliminated.toFixed(4)),
        smithRatio: Number((riskEliminated / s.durationHours).toFixed(4)),
        exposureHoursSegment: Number(segment.toFixed(4)),
      });
    }

    return { totalRiskHours, trace };
  };

  // Compute exact baseline permutations:
  // 1. Naive CVSS-first baseline (scanner default: CVSS desc -> riskEliminated desc -> duration desc)
  const naiveCvssRaw = [...norm]
    .sort((a, b) => {
      if (Math.abs(b.cvssScore - a.cvssScore) > 1e-9) return b.cvssScore - a.cvssScore;
      if (Math.abs(b.rawRiskEliminated - a.rawRiskEliminated) > 1e-9) {
        return b.rawRiskEliminated - a.rawRiskEliminated;
      }
      if (Math.abs(b.durationHours - a.durationHours) > 1e-9) {
        return b.durationHours - a.durationHours;
      }
      return a.originalOrder - b.originalOrder;
    })
    .map((s) => s.index);
  const naiveCvssOrder = repairPrerequisiteOrder(naiveCvssRaw, prereqsByIdx);

  // 2. Edge-Greedy baseline (duration-blind: pathsBroken desc -> riskEliminated desc -> original order)
  const edgeGreedyRaw = [...norm]
    .sort((a, b) => {
      if (b.rawPathsBroken !== a.rawPathsBroken) return b.rawPathsBroken - a.rawPathsBroken;
      if (Math.abs(b.rawRiskEliminated - a.rawRiskEliminated) > 1e-9) {
        return b.rawRiskEliminated - a.rawRiskEliminated;
      }
      return a.originalOrder - b.originalOrder;
    })
    .map((s) => s.index);
  const edgeGreedyOrder = repairPrerequisiteOrder(edgeGreedyRaw, prereqsByIdx);

  const naiveCvssEval = evaluateOrder(naiveCvssOrder);
  const edgeGreedyEval = evaluateOrder(edgeGreedyOrder);

  // Compute optimal Anytime Risk-Integral sequence
  const exactDpLimit = Math.min(14, Math.max(1, options?.exactDpMaxSteps ?? 12));
  let algorithm: 'held-karp-exact' | 'smith-greedy';
  let optimalOrder: number[];

  if (m <= exactDpLimit) {
    algorithm = 'held-karp-exact';
    const numStates = 1 << m;
    const riskAtMask = new Float64Array(numStates);

    if (options?.evaluateSubsetRisk) {
      for (let mask = 0; mask < numStates; mask++) {
        const applied = new Set<number>();
        for (let i = 0; i < m; i++) {
          if ((mask & (1 << i)) !== 0) applied.add(i);
        }
        riskAtMask[mask] = evalResidualRisk(applied);
      }
    } else {
      // Fast bitmask prerequisite evaluation: O(m * 2^m) with zero Set allocations
      const reqMask = new Int32Array(m);
      for (let i = 0; i < m; i++) {
        let rm = 0;
        for (const p of prereqsByIdx[i]) rm |= 1 << p;
        reqMask[i] = rm;
      }
      for (let mask = 0; mask < numStates; mask++) {
        let eliminated = 0;
        for (let i = 0; i < m; i++) {
          if ((mask & (1 << i)) !== 0 && (mask & reqMask[i]) === reqMask[i]) {
            eliminated += norm[i].rawRiskEliminated;
          }
        }
        riskAtMask[mask] = Math.max(0, safeTotalRisk - eliminated);
      }
    }

    const dp = new Float64Array(numStates);
    dp.fill(Number.POSITIVE_INFINITY);
    const parentStep = new Int8Array(numStates);
    parentStep.fill(-1);
    dp[0] = 0;

    for (let mask = 0; mask < numStates; mask++) {
      const base = dp[mask];
      if (!Number.isFinite(base)) continue;
      const curRisk = riskAtMask[mask];

      for (let i = 0; i < m; i++) {
        const bit = 1 << i;
        if ((mask & bit) !== 0) continue;
        const nextMask = mask | bit;
        const cand = base + norm[i].durationHours * curRisk;
        if (cand < dp[nextMask] - 1e-12) {
          dp[nextMask] = cand;
          parentStep[nextMask] = i;
        }
      }
    }

    optimalOrder = new Array<number>(m);
    let curMask = numStates - 1;
    for (let pos = m - 1; pos >= 0; pos--) {
      const stepIdx = parentStep[curMask];
      optimalOrder[pos] = stepIdx;
      curMask &= ~(1 << stepIdx);
    }
  } else {
    algorithm = 'smith-greedy';
    const remaining = new Set<number>(norm.map((s) => s.index));
    const applied = new Set<number>();
    optimalOrder = [];

    // Helper: collect minimal prerequisite closure of idx within remaining
    const collectBundle = (targetIdx: number): number[] => {
      const bundle: number[] = [];
      const seen = new Set<number>();
      const visit = (idx: number) => {
        if (applied.has(idx) || seen.has(idx)) return;
        seen.add(idx);
        for (const p of prereqsByIdx[idx]) visit(p);
        bundle.push(idx);
      };
      visit(targetIdx);
      return bundle;
    };

    while (remaining.size > 0) {
      const curRisk = evalResidualRisk(applied);
      let bestBundle: number[] = [];
      let bestRatio = -1;
      let bestDuration = Number.POSITIVE_INFINITY;

      for (const idx of remaining) {
        const bundle = collectBundle(idx);
        let dur = 0;
        const trial = new Set(applied);
        for (const b of bundle) {
          dur += norm[b].durationHours;
          trial.add(b);
        }
        const gain = Math.max(0, curRisk - evalResidualRisk(trial));
        const ratio = dur > 0 ? gain / dur : 0;

        if (
          ratio > bestRatio + 1e-12 ||
          (Math.abs(ratio - bestRatio) <= 1e-12 && dur < bestDuration - 1e-12)
        ) {
          bestRatio = ratio;
          bestDuration = dur;
          bestBundle = bundle;
        }
      }

      // Parallel-bypass 2-step bundle lookahead when all single/prereq bundles yield 0 marginal gain
      if (bestRatio <= 1e-12 && remaining.size >= 2 && options?.evaluateSubsetRisk) {
        const fastPool = [...remaining]
          .sort((a, b) => norm[a].durationHours - norm[b].durationHours)
          .slice(0, 24);
        for (let a = 0; a < fastPool.length; a++) {
          for (let b = a + 1; b < fastPool.length; b++) {
            const ia = fastPool[a];
            const ib = fastPool[b];
            const dur = norm[ia].durationHours + norm[ib].durationHours;
            const trial = new Set(applied);
            trial.add(ia);
            trial.add(ib);
            const gain = Math.max(0, curRisk - evalResidualRisk(trial));
            const ratio = dur > 0 ? gain / dur : 0;
            if (ratio > bestRatio + 1e-12) {
              bestRatio = ratio;
              bestDuration = dur;
              bestBundle =
                norm[ia].durationHours <= norm[ib].durationHours ? [ia, ib] : [ib, ia];
            }
          }
        }
      }

      if (bestBundle.length === 0) {
        const first = [...remaining][0];
        bestBundle = [first];
      }

      for (const b of bestBundle) {
        if (!remaining.has(b)) continue;
        remaining.delete(b);
        applied.add(b);
        optimalOrder.push(b);
      }
    }

    // Exact adjacent-swap 2-opt polish pass guaranteeing local optimality
    let curScore = evaluateOrder(optimalOrder).totalRiskHours;
    let improved = true;
    let passes = 0;
    while (improved && passes < 16) {
      improved = false;
      passes++;
      for (let i = 0; i < optimalOrder.length - 1; i++) {
        const swapped = [...optimalOrder];
        const tmp = swapped[i];
        swapped[i] = swapped[i + 1];
        swapped[i + 1] = tmp;
        const candScore = evaluateOrder(swapped).totalRiskHours;
        if (candScore < curScore - 1e-9) {
          optimalOrder = swapped;
          curScore = candScore;
          improved = true;
        }
      }
    }
  }

  // Guarantee optimal schedule is never worse than either baseline even in large heuristic mode
  let optEval = evaluateOrder(optimalOrder);
  if (naiveCvssEval.totalRiskHours < optEval.totalRiskHours - 1e-9) {
    optEval = naiveCvssEval;
  }
  if (edgeGreedyEval.totalRiskHours < optEval.totalRiskHours - 1e-9) {
    optEval = edgeGreedyEval;
  }

  const totalDurationHours = norm.reduce((acc, s) => acc + s.durationHours, 0);
  const optimalRiskHours = optEval.totalRiskHours;
  const naiveCvssRiskHours = naiveCvssEval.totalRiskHours;
  const edgeGreedyRiskHours = edgeGreedyEval.totalRiskHours;

  const pctSaved = (baseline: number, opt: number): number => {
    if (baseline <= 1e-12) return 0;
    return Number((Math.max(0, (baseline - opt) / baseline) * 100).toFixed(2));
  };

  const riskHoursSavedVsCvssPct = pctSaved(naiveCvssRiskHours, optimalRiskHours);
  const riskHoursSavedVsGreedyPct = pctSaved(edgeGreedyRiskHours, optimalRiskHours);
  const riskHoursSavedPct =
    riskHoursSavedVsCvssPct > 0 ? riskHoursSavedVsCvssPct : riskHoursSavedVsGreedyPct;

  return {
    totalRiskBefore: Number(safeTotalRisk.toFixed(4)),
    totalDurationHours: Number(totalDurationHours.toFixed(4)),
    optimalRiskHours: Number(optimalRiskHours.toFixed(4)),
    naiveCvssRiskHours: Number(naiveCvssRiskHours.toFixed(4)),
    edgeGreedyRiskHours: Number(edgeGreedyRiskHours.toFixed(4)),
    riskHoursSavedVsCvssPct,
    riskHoursSavedVsGreedyPct,
    riskHoursSavedPct,
    algorithm,
    riskModel,
    orderedSteps: optEval.trace,
    elapsedMs: Number((performance.now() - start).toFixed(3)),
  };
}

/** Alias for `sequenceAnytimeRiskIntegral` for ergonomic callers. */
export const sequenceAnytimePlan = sequenceAnytimeRiskIntegral;

/**
 * Builds a fast, exact unbounded subset-risk callback `R(S)` over the minimal active corridor
 * `R_fwd(Entries) ∩ R_rev(TierZero)` of `(nodeCache, edgeCache)` so Anytime sequencing evaluates
 * true non-additive detour risk rather than an additive surrogate.
 */
export function createExactGraphSubsetRiskEvaluator(
  nodeCache: Map<string, GraphNode>,
  edgeCache: Map<string, GraphEdge>,
  baseCutIds: Iterable<string> = [],
  options?: {
    unweighted?: boolean;
    riskWeights?: CostAwareAuditOptions['riskWeights'];
    runtimeTelemetry?: CostAwareAuditOptions['runtimeTelemetry'];
  }
): (appliedCutIds: ReadonlySet<string>) => number {
  const baseCutSet = new Set(baseCutIds);
  const unweighted = Boolean(options?.unweighted);

  const inByTo = new Map<string, GraphEdge[]>();
  const outByFrom = new Map<string, GraphEdge[]>();
  for (const e of edgeCache.values()) {
    if (isEdgeRemovedByCuts(e, baseCutSet)) continue;
    if (!nodeCache.has(e.from) || !nodeCache.has(e.to)) continue;
    let inc = inByTo.get(e.to);
    if (!inc) {
      inc = [];
      inByTo.set(e.to, inc);
    }
    inc.push(e);
    let out = outByFrom.get(e.from);
    if (!out) {
      out = [];
      outByFrom.set(e.from, out);
    }
    out.push(e);
  }

  // Reverse BFS from all TierZero targets
  const revReach = new Set<string>();
  const q: string[] = [];
  for (const n of nodeCache.values()) {
    if (n.tierZero) {
      revReach.add(n.id);
      q.push(n.id);
    }
  }
  for (let qi = 0; qi < q.length; qi++) {
    const v = q[qi];
    for (const e of inByTo.get(v) ?? []) {
      if (!revReach.has(e.from)) {
        revReach.add(e.from);
        q.push(e.from);
      }
    }
  }

  // Forward BFS from all entry points restricted to revReach
  const corridorIds = new Set<string>();
  const fq: string[] = [];
  for (const n of nodeCache.values()) {
    if (n.isEntryPoint && revReach.has(n.id)) {
      corridorIds.add(n.id);
      fq.push(n.id);
    }
  }
  for (let qi = 0; qi < fq.length; qi++) {
    const u = fq[qi];
    for (const e of outByFrom.get(u) ?? []) {
      if (revReach.has(e.to) && !corridorIds.has(e.to)) {
        corridorIds.add(e.to);
        fq.push(e.to);
      }
    }
  }

  const corridorNodes: GraphNode[] = [];
  for (const id of corridorIds) {
    const n = nodeCache.get(id);
    if (n) corridorNodes.push(n);
  }
  const corridorEdges: GraphEdge[] = [];
  for (const id of corridorIds) {
    for (const e of outByFrom.get(id) ?? []) {
      if (corridorIds.has(e.to)) corridorEdges.push(e);
    }
  }

  return (appliedCutIds: ReadonlySet<string>): number => {
    if (corridorNodes.length === 0 || corridorEdges.length === 0) return 0;
    if (unweighted) {
      return computeExactUnboundedReachability(corridorNodes, corridorEdges, appliedCutIds, {
        mode: 'count-only',
      }).reachablePairs;
    }
    const res = computeExactUnboundedReachability(corridorNodes, corridorEdges, appliedCutIds, {
      mode: 'all-witnesses',
    });
    let totalRisk = 0;
    for (let i = 0; i < res.witnesses.length; i++) {
      const w = res.witnesses[i];
      const entryNode = nodeCache.get(w.entryId);
      const isToxic = w.entryId === 'entry:internet' || Boolean(entryNode?.internetExposed);
      totalRisk += computePathRiskWeight(
        {
          entryId: w.entryId,
          targetId: w.targetId,
          isToxic,
          edgeIds: w.edgeIds,
        },
        edgeCache,
        nodeCache,
        options?.riskWeights,
        options?.runtimeTelemetry
      );
    }
    return totalRisk;
  };
}
