import { CYPHER_QUERIES } from '../cypher/queries.js';
import type {
  CostAwareAuditOptions,
  CostAwareMinimalCutResult,
  CostAwareMinimalCutStep,
  CutCostSpec,
  GraphEdge,
  GraphNode,
  RelateDriver,
  RelateQueryResult,
  RemediationKind,
  Severity,
  SimulatedCutHints,
  ZeroDayVirtualPatchReport,
} from '../model/types.js';
import { computeCutCostSpecs, computePathRiskWeight } from './costModel.js';
import { buildWeightedCapacityGraph, computeWeightedDinicMinCut } from './dinicMinCut.js';
import { computeAttackDominators, pruneCandidatesByDominators } from './dominators.js';
import {
  createExactGraphSubsetRiskEvaluator,
  sequenceAnytimeRiskIntegral,
} from './anytimeSequencer.js';
import { computeExactUnboundedReachability } from './unboundedReachability.js';

const RS = '\x1e';
const US = '\x1f';
const BOUNDED_CYPHER_HOP_LIMIT = 128;

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

function sanitizeCell(v: unknown): string {
  return String(v ?? '').replace(/[\x1e\x1f]/g, ' ');
}

export interface CostLivePathRec {
  key: string;
  entryId: string;
  targetId: string;
  isToxic: boolean;
  hops: number;
  nodeIds: string[];
  edgeIds: string[];
  allCutIds: Set<string>;
  remCutIds: Set<string>;
  riskWeight: number;
}

interface CandidateCache {
  deadPairs: Set<string>;
  witnesses: Map<string, CostLivePathRec>;
}

function parseRow(
  row: Record<string, unknown>,
  nodeCache: Map<string, GraphNode>,
  edgeCache: Map<string, GraphEdge>,
  costSpecs: Map<string, CutCostSpec>,
  riskWeights: CostAwareAuditOptions['riskWeights'],
  unweighted: boolean,
  runtimeTelemetry?: CostAwareAuditOptions['runtimeTelemetry']
): CostLivePathRec | null {
  const rawNodeIds = Array.isArray(row.nodeIds) ? row.nodeIds.map(String) : [];
  const rawEdgeIds = Array.isArray(row.edgeIds) ? row.edgeIds.map(String) : [];
  if (rawNodeIds.length < 2 || rawEdgeIds.length < 1) return null;

  const entryIdHint = row.entryId ? String(row.entryId) : rawNodeIds[0];
  const isReversed =
    rawNodeIds[0] !== entryIdHint && rawNodeIds[rawNodeIds.length - 1] === entryIdHint;
  const nodeIds = isReversed ? [...rawNodeIds].reverse() : rawNodeIds;
  const edgeIds = isReversed ? [...rawEdgeIds].reverse() : rawEdgeIds;

  const entryId = nodeIds[0];
  const targetId = nodeIds[nodeIds.length - 1];
  const entryNode = nodeCache.get(entryId);
  const isToxic = entryId === 'entry:internet' || Boolean(entryNode?.internetExposed);

  const allCutIds = new Set<string>();
  const remCutIds = new Set<string>();
  for (const eid of edgeIds) {
    const e = edgeCache.get(eid);
    if (!e) continue;
    allCutIds.add(e.cutId);
    const spec = costSpecs.get(e.cutId);
    if (e.remediable && spec && Number.isFinite(spec.effectiveCost)) {
      remCutIds.add(e.cutId);
    }
  }

  const riskWeight = unweighted
    ? 1
    : computePathRiskWeight(
        { entryId, targetId, isToxic, edgeIds },
        edgeCache,
        nodeCache,
        riskWeights,
        runtimeTelemetry
      );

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
    riskWeight,
  };
}

function buildAffectedQuery(
  dirtyPairs: CostLivePathRec[],
  useUnbounded = false
): {
  cypher: string;
  params: Record<string, unknown>;
} {
  if (dirtyPairs.length <= 16) {
    return {
      cypher: useUnbounded
        ? CYPHER_QUERIES.checkAffectedPairsUnbounded
        : CYPHER_QUERIES.checkAffectedPairs,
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
    cypher: useUnbounded
      ? CYPHER_QUERIES.checkAffectedGroupedUnbounded
      : CYPHER_QUERIES.checkAffectedGrouped,
    params: { groups },
  };
}

/**
 * Replays each returned prefix of `steps` via `computeExactUnboundedReachability(..., { mode: 'count-only' })`
 * so `step`, `pathsBrokenThisStep`, `pathsRemainingAfter`, `reachablePairsAfter`, `exposurePctAfter`,
 * `riskEliminatedThisStep`, and `riskPerCostRatio` match the exact final order after pruning or Anytime reordering.
 */
export function replayStepPrefixMetrics(
  steps: CostAwareMinimalCutStep[],
  baseCutIds: Iterable<string>,
  nodeCache: Map<string, GraphNode>,
  edgeCache: Map<string, GraphEdge>,
  options?: {
    unweighted?: boolean;
    riskWeights?: CostAwareAuditOptions['riskWeights'];
    runtimeTelemetry?: CostAwareAuditOptions['runtimeTelemetry'];
  }
): CostAwareMinimalCutStep[] {
  if (steps.length === 0) return [];
  const unweighted = Boolean(options?.unweighted);
  const { denomSet, denom } = computeDenominatorEntries(nodeCache);
  const exactRiskEval = createExactGraphSubsetRiskEvaluator(nodeCache, edgeCache, baseCutIds, {
    unweighted,
    riskWeights: options?.riskWeights,
    runtimeTelemetry: options?.runtimeTelemetry,
  });

  const appliedAll = new Set<string>(baseCutIds);
  const appliedSteps = new Set<string>();
  const initReach = computeExactUnboundedReachability(
    nodeCache.values(),
    edgeCache.values(),
    appliedAll,
    { mode: 'count-only' }
  );
  let prevPairs = initReach.reachablePairs;
  let prevRisk = exactRiskEval(appliedSteps);

  const out: CostAwareMinimalCutStep[] = new Array(steps.length);
  for (let idx = 0; idx < steps.length; idx++) {
    const s = steps[idx];
    appliedAll.add(s.cutId);
    appliedSteps.add(s.cutId);

    const curReach = computeExactUnboundedReachability(
      nodeCache.values(),
      edgeCache.values(),
      appliedAll,
      { mode: 'count-only' }
    );
    const curPairs = curReach.reachablePairs;
    const pathsBrokenThisStep = Math.max(0, prevPairs - curPairs);
    const curRisk = exactRiskEval(appliedSteps);
    const riskEliminatedThisStep = Number(Math.max(0, prevRisk - curRisk).toFixed(4));
    const ratio = unweighted
      ? pathsBrokenThisStep
      : Number.isFinite(s.effectiveCost) && s.effectiveCost > 0
        ? riskEliminatedThisStep / s.effectiveCost
        : 0;

    let survivingDenom = 0;
    const reachedEntries = curReach.reachedEntryIds ?? [];
    for (let i = 0; i < reachedEntries.length; i++) {
      if (denomSet.has(reachedEntries[i])) survivingDenom++;
    }
    const exposurePctAfter = Number(((Math.min(survivingDenom, denom) / denom) * 100).toFixed(1));

    out[idx] = {
      ...s,
      step: idx + 1,
      pathsBrokenThisStep,
      pathsRemainingAfter: curPairs,
      reachablePairsAfter: curPairs,
      exposurePctAfter,
      riskEliminatedThisStep,
      riskPerCostRatio: Number(ratio.toFixed(4)),
    };

    prevPairs = curPairs;
    prevRisk = curRisk;
  }

  return out;
}

function hintsForCuts(
  cutIds: string[],
  cutFromMap: Map<string, string[]>
): SimulatedCutHints | undefined {
  if (cutIds.length === 0) return undefined;
  const fromSet = new Set<string>();
  for (const cid of cutIds) {
    const ids = cutFromMap.get(cid);
    if (!ids) return undefined;
    for (const fid of ids) fromSet.add(fid);
  }
  return fromSet.size > 0 ? { fromIds: [...fromSet] } : undefined;
}

function computeDenominatorEntries(nodeCache: Map<string, GraphNode>): {
  denomEntries: GraphNode[];
  denomSet: Set<string>;
  denom: number;
} {
  const allEntries = [...nodeCache.values()].filter((n) => n.isEntryPoint);
  const internalEntries = allEntries.filter(
    (n) => n.id !== 'entry:internet' && n.metadata?.external !== true
  );
  const denomEntries = internalEntries.length > 0 ? internalEntries : allEntries;
  return {
    denomEntries,
    denomSet: new Set(denomEntries.map((n) => n.id)),
    denom: Math.max(1, denomEntries.length),
  };
}

function resolveMitigationConfidence(edge: GraphEdge): 'EXACT_GRAPH_CUT' | 'DEFENSE_IN_DEPTH_HOST' {
  if (
    edge.remediationKind === 'enforce-runtime-mac' ||
    edge.kind === 'RUNTIME_MAC_BYPASS' ||
    edge.cutId.startsWith('vpatch:seccomp-mac:')
  ) {
    return 'DEFENSE_IN_DEPTH_HOST';
  }
  return 'EXACT_GRAPH_CUT';
}

function resolveRemediationKind(edge: GraphEdge): RemediationKind {
  return edge.remediationKind === 'none' ? 'narrow-role-rule' : edge.remediationKind;
}

/**
 * Cost-Aware Cross-Plane Minimal-Cut Solver verified via Relate 1.5.0 MVCC rollbacks.
 *
 * Implements:
 * - Exact non-submodular Safe-CELF upper bound UB_R(c) / w(c) (zero false pruning).
 * - Larger-DeltaR tie-breaking (prevents shared hub cut fragmentation).
 * - Parallel MVCC cost-weighted 2-cut lookahead in the zero-marginal-gain regime.
 * - Integer-scaled Dinic min-cut saturated-set guidance Phi_w(c) + instant UNREMEDIABLE_RESIDUAL quarantine.
 * - Backward redundancy pruning via Relate MVCC producing both `immediateVirtualPatches` ('triage')
 *   and inclusion-minimal `permanentMinimalCut` ('min-cost').
 */
export async function runCostAwareMinimalCut(
  driver: RelateDriver,
  nodeCache: Map<string, GraphNode>,
  edgeCache: Map<string, GraphEdge>,
  cutFromMap: Map<string, string[]>,
  initialLiveMap?: Map<string, CostLivePathRec> | null,
  options?: CostAwareAuditOptions
): Promise<CostAwareMinimalCutResult> {
  const start = performance.now();
  const objective = options?.objective ?? 'triage';
  const unweighted = objective === 'unweighted';
  const baseCutIds = options?.cutIds ?? [];
  const baseCutSet = new Set(baseCutIds);
  const useUnbounded = nodeCache.size > BOUNDED_CYPHER_HOP_LIMIT;
  const shortestPathsQuery = useUnbounded
    ? CYPHER_QUERIES.shortestPathsToTierZeroUnbounded
    : CYPHER_QUERIES.shortestPathsToTierZero;
  const countRemainingQuery = useUnbounded
    ? CYPHER_QUERIES.countRemainingActiveUnbounded
    : CYPHER_QUERIES.countRemainingActive;

  const costSpecs = computeCutCostSpecs(edgeCache.values(), options);

  // Sample edge map per cutId (prefer remediable edges)
  const cutSampleEdge = new Map<string, GraphEdge>();
  for (const e of edgeCache.values()) {
    const prev = cutSampleEdge.get(e.cutId);
    if (!prev || (!prev.remediable && e.remediable)) {
      cutSampleEdge.set(e.cutId, e);
    }
  }

  // Hydrate initial live paths from caller or Relate
  const curLive = new Map<string, CostLivePathRec>();
  if (initialLiveMap && initialLiveMap.size > 0) {
    for (const [k, rec] of initialLiveMap.entries()) {
      const remCutIds = new Set<string>();
      for (const eid of rec.edgeIds) {
        const e = edgeCache.get(eid);
        if (!e) continue;
        const spec = costSpecs.get(e.cutId);
        if (e.remediable && spec && Number.isFinite(spec.effectiveCost)) {
          remCutIds.add(e.cutId);
        }
      }
      const riskWeight = unweighted
        ? 1
        : computePathRiskWeight(
            {
              entryId: rec.entryId,
              targetId: rec.targetId,
              isToxic: rec.isToxic,
              edgeIds: rec.edgeIds,
            },
            edgeCache,
            nodeCache,
            options?.riskWeights,
            options?.runtimeTelemetry
          );
      curLive.set(k, { ...rec, remCutIds, riskWeight });
    }
  } else {
    const pathRes = await driver.withSimulatedCuts(
      baseCutIds,
      (q) => q(shortestPathsQuery),
      hintsForCuts(baseCutIds, cutFromMap)
    );
    for (const row of pathRes.rows) {
      const parsed = parseRow(
        row,
        nodeCache,
        edgeCache,
        costSpecs,
        options?.riskWeights,
        unweighted,
        options?.runtimeTelemetry
      );
      if (parsed) curLive.set(parsed.key, parsed);
    }
  }

  const totalRiskBefore = [...curLive.values()].reduce((s, p) => s + p.riskWeight, 0);
  const { denomSet, denom } = computeDenominatorEntries(nodeCache);

  const countExposurePct = (
    liveMap: Map<string, CostLivePathRec>,
    deadKeys: Set<string>,
    extraUnremediable: Map<string, CostLivePathRec>
  ): number => {
    const surviving = new Set<string>();
    for (const [k, rec] of liveMap.entries()) {
      if (deadKeys.has(k)) continue;
      if (denomSet.has(rec.entryId)) surviving.add(rec.entryId);
    }
    for (const rec of extraUnremediable.values()) {
      if (denomSet.has(rec.entryId)) surviving.add(rec.entryId);
    }
    return Number(((Math.min(surviving.size, denom) / denom) * 100).toFixed(1));
  };

  const candidateCaches = new Map<string, CandidateCache>();
  const getCache = (cid: string): CandidateCache => {
    let c = candidateCaches.get(cid);
    if (!c) {
      c = { deadPairs: new Set(), witnesses: new Map() };
      candidateCaches.set(cid, c);
    }
    return c;
  };

  const evaluateCandidate = async (
    cid: string,
    affected: CostLivePathRec[],
    appliedCuts: string[],
    appliedSet: Set<string>
  ): Promise<{
    pathsBroken: number;
    riskBroken: number;
    toxicBroken: number;
    deadKeys: Set<string>;
  }> => {
    const cache = getCache(cid);
    const deadKeys = new Set<string>();
    const dirty: CostLivePathRec[] = [];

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

    if (dirty.length > 0) {
      const nextCuts = [...appliedCuts, cid];
      const { cypher, params } = buildAffectedQuery(dirty, useUnbounded);
      const res = await driver.withSimulatedCuts(
        nextCuts,
        (q) => q(cypher, params),
        hintsForCuts(nextCuts, cutFromMap)
      );
      const survivedKeys = new Set<string>();
      for (const row of res.rows) {
        const rec = parseRow(
          row,
          nodeCache,
          edgeCache,
          costSpecs,
          options?.riskWeights,
          unweighted,
          options?.runtimeTelemetry
        );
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

    let riskBroken = 0;
    let toxicBroken = 0;
    for (const p of affected) {
      if (deadKeys.has(p.key)) {
        riskBroken += p.riskWeight;
        if (p.isToxic) toxicBroken += 1;
      }
    }

    return {
      pathsBroken: deadKeys.size,
      riskBroken,
      toxicBroken,
      deadKeys,
    };
  };

  const greedyCuts = [...baseCutIds];
  const greedySet = new Set(baseCutSet);
  const unremediableMap = new Map<string, CostLivePathRec>();
  const steps: CostAwareMinimalCutStep[] = [];

  const MAX_STEPS = 25;
  let stepNum = 0;

  while (curLive.size > 0 && stepNum < MAX_STEPS) {
    // 1. Quarantine any pair whose current live shortest path has 0 finite-cost remediable cuts!
    //    (Every edge on that live path is un-cuttable => provably unremediable!)
    for (const [k, rec] of [...curLive.entries()]) {
      let hasFinite = false;
      for (const cid of rec.remCutIds) {
        if (greedySet.has(cid)) continue;
        const spec = costSpecs.get(cid);
        if (spec && Number.isFinite(spec.effectiveCost)) {
          hasFinite = true;
          break;
        }
      }
      if (!hasFinite) {
        unremediableMap.set(k, rec);
        curLive.delete(k);
      }
    }

    if (curLive.size === 0) break;

    // 2. Collect affected pair sets per finite-cost active cutId
    const activeByCut = new Map<string, CostLivePathRec[]>();
    for (const rec of curLive.values()) {
      for (const cid of rec.remCutIds) {
        if (greedySet.has(cid)) continue;
        const spec = costSpecs.get(cid);
        if (!spec || !Number.isFinite(spec.effectiveCost)) continue;
        let list = activeByCut.get(cid);
        if (!list) {
          list = [];
          activeByCut.set(cid, list);
        }
        list.push(rec);
      }
    }
    if (activeByCut.size === 0) {
      for (const [k, rec] of curLive.entries()) unremediableMap.set(k, rec);
      curLive.clear();
      break;
    }

    // 3. Exact non-submodular Safe-CELF upper bounds: UB_ratio = UB_R(c) / w(c)
    const ranked: Array<{
      cid: string;
      affected: CostLivePathRec[];
      effectiveCost: number;
      ubRisk: number;
      ubPaths: number;
      ubRatio: number;
      dirtyCount: number;
      rawCount: number;
    }> = [];

    for (const [cid, affected] of activeByCut.entries()) {
      const spec = costSpecs.get(cid)!;
      const cache = getCache(cid);
      let ubRisk = 0;
      let ubPaths = 0;
      let dirtyCount = 0;
      for (const p of affected) {
        if (cache.deadPairs.has(p.key)) {
          ubRisk += p.riskWeight;
          ubPaths += 1;
          continue;
        }
        const wit = cache.witnesses.get(p.key);
        if (wit) {
          let valid = true;
          for (const c of wit.allCutIds) {
            if (greedySet.has(c)) {
              valid = false;
              break;
            }
          }
          if (valid) continue;
        }
        ubRisk += p.riskWeight;
        ubPaths += 1;
        dirtyCount += 1;
      }
      const effCost = unweighted ? 1 : spec.effectiveCost;
      const ubRatio = unweighted ? ubPaths : ubRisk / effCost;
      ranked.push({
        cid,
        affected,
        effectiveCost: spec.effectiveCost,
        ubRisk,
        ubPaths,
        ubRatio,
        dirtyCount,
        rawCount: affected.length,
      });
    }

    ranked.sort((a, b) => {
      if (Math.abs(b.ubRatio - a.ubRatio) > 1e-12) return b.ubRatio - a.ubRatio;
      if (a.dirtyCount !== b.dirtyCount) return a.dirtyCount - b.dirtyCount;
      if (b.ubRisk !== a.ubRisk) return b.ubRisk - a.ubRisk;
      if (b.rawCount !== a.rawCount) return b.rawCount - a.rawCount;
      return a.cid.localeCompare(b.cid);
    });

    // KubeCut v3: Exact Lengauer-Tarjan Dominator Equivalence-Class Pruning (100% optimal cut preservation!)
    let activeRanked = ranked;
    if (options?.useDominatorPruning !== false && ranked.length > 1) {
      const domAnalysis = computeAttackDominators(nodeCache, edgeCache, [...curLive.values()], {
        excludedCutIds: greedySet,
        costSpecs,
        unweighted,
      });
      const severityByCut = new Map<string, Severity>();
      for (const [cid, e] of cutSampleEdge.entries()) severityByCut.set(cid, e.severity);
      const pruned = pruneCandidatesByDominators(ranked, domAnalysis, costSpecs, {
        unweighted,
        severityByCut,
      });
      if (pruned.kept.length > 0) {
        activeRanked = pruned.kept;
      }
    }

    let best: {
      cid: string;
      edge: GraphEdge;
      spec: CutCostSpec;
      ratio: number;
      riskBroken: number;
      pathsBroken: number;
      toxicBroken: number;
      rawCount: number;
      deadKeys: Set<string>;
      affected: CostLivePathRec[];
    } | null = null;

    for (const cand of activeRanked) {
      // Exact branch-and-bound pruning (strict < preserves exact tie-breaking!)
      if (best && cand.ubRatio < best.ratio - 1e-12) break;

      const edge = cutSampleEdge.get(cand.cid);
      const spec = costSpecs.get(cand.cid);
      if (!edge || !spec) continue;

      const ev = await evaluateCandidate(cand.cid, cand.affected, greedyCuts, greedySet);
      const ratio = unweighted ? ev.pathsBroken : ev.riskBroken / spec.effectiveCost;

      const isBetter =
        !best ||
        ratio > best.ratio + 1e-9 ||
        (Math.abs(ratio - best.ratio) <= 1e-9 &&
          (ev.riskBroken > best.riskBroken + 1e-9 ||
            (Math.abs(ev.riskBroken - best.riskBroken) <= 1e-9 &&
              (ev.pathsBroken > best.pathsBroken ||
                (ev.pathsBroken === best.pathsBroken &&
                  (ev.toxicBroken > best.toxicBroken ||
                    (ev.toxicBroken === best.toxicBroken &&
                      (cand.rawCount > best.rawCount ||
                        (cand.rawCount === best.rawCount &&
                          SEVERITY_RANK[edge.severity] > SEVERITY_RANK[best.edge.severity])))))))));

      if (isBetter) {
        best = {
          cid: cand.cid,
          edge,
          spec,
          ratio,
          riskBroken: ev.riskBroken,
          pathsBroken: ev.pathsBroken,
          toxicBroken: ev.toxicBroken,
          rawCount: cand.rawCount,
          deadKeys: ev.deadKeys,
          affected: cand.affected,
        };
      }
    }

    if (!best) break;

    // 4. Zero-marginal-gain regime (parallel bypass detours OR unbreakable all-INF parallel bypass!)
    if (best.pathsBroken === 0) {
      // First run Dinic on remaining pairs to immediately quarantine any pair with an unbreakable all-INF bypass!
      const weightedAdj = buildWeightedCapacityGraph(edgeCache.values(), greedySet, costSpecs);
      const dinicByPair = new Map<string, ReturnType<typeof computeWeightedDinicMinCut>>();
      let quarantinedAny = false;

      for (const [k, p] of [...curLive.entries()]) {
        const dRes = computeWeightedDinicMinCut(weightedAdj, p.entryId, p.targetId);
        if (dRes.unremediable) {
          unremediableMap.set(k, p);
          curLive.delete(k);
          quarantinedAny = true;
        } else {
          dinicByPair.set(k, dRes);
        }
      }

      if (curLive.size === 0) break;
      // If quarantining unremediable pairs changed the active set, recompute cleanly on next iteration
      if (quarantinedAny && curLive.size > 0) {
        // Check if any remaining candidate now has positive gain or proceed directly to lookahead
        const remainingCuts = new Set<string>();
        for (const p of curLive.values()) {
          for (const c of p.remCutIds) if (!greedySet.has(c)) remainingCuts.add(c);
        }
        if (remainingCuts.size === 0) continue;
      }

      let selectedZeroGainCid: string | null = null;

      // Stage 1: Cost-Weighted Parallel MVCC 2-Cut Lookahead
      const pairScore = new Map<
        string,
        { c: string; d: string; ubRisk: number; combinedCost: number; pairs: Map<string, CostLivePathRec> }
      >();

      for (const [c, affectedC] of activeByCut.entries()) {
        const specC = costSpecs.get(c);
        if (!specC || !Number.isFinite(specC.effectiveCost)) continue;
        const cacheC = getCache(c);
        for (const p of affectedC) {
          if (!curLive.has(p.key)) continue;
          const wit = cacheC.witnesses.get(p.key);
          if (!wit) continue;
          for (const d of wit.remCutIds) {
            if (d === c || greedySet.has(d)) continue;
            const specD = costSpecs.get(d);
            if (!specD || !Number.isFinite(specD.effectiveCost)) continue;
            const [first, second] = c < d ? [c, d] : [d, c];
            const key = `${first}||${second}`;
            let entry = pairScore.get(key);
            if (!entry) {
              entry = {
                c: first,
                d: second,
                ubRisk: 0,
                combinedCost: unweighted ? 2 : specC.effectiveCost + specD.effectiveCost,
                pairs: new Map(),
              };
              pairScore.set(key, entry);
            }
            if (!entry.pairs.has(p.key)) {
              entry.pairs.set(p.key, p);
              entry.ubRisk += p.riskWeight;
            }
          }
        }
      }

      const topPairs = [...pairScore.values()]
        .sort((a, b) => b.ubRisk / b.combinedCost - a.ubRisk / a.combinedCost)
        .slice(0, 12);

      let bestPairRatio = 0;
      let bestPairGain = 0;
      let bestPairLead: string | null = null;

      if (topPairs.length > 0) {
        const pairDirtyLists = topPairs.map((pr) => {
          const affectedUnion = new Map<string, CostLivePathRec>(pr.pairs);
          for (const p of activeByCut.get(pr.c) ?? []) {
            if (curLive.has(p.key)) affectedUnion.set(p.key, p);
          }
          for (const p of activeByCut.get(pr.d) ?? []) {
            if (curLive.has(p.key)) affectedUnion.set(p.key, p);
          }
          return [...affectedUnion.values()];
        });

        let pairResults: RelateQueryResult[];
        if (driver.withParallelSimulatedCuts && topPairs.length > 1) {
          const tasks = topPairs.map((pr, idx) => {
            const testCuts = [...greedyCuts, pr.c, pr.d];
            const { cypher, params } = buildAffectedQuery(pairDirtyLists[idx], useUnbounded);
            return {
              cutIds: testCuts,
              hints: hintsForCuts(testCuts, cutFromMap),
              cypher,
              params,
            };
          });
          const batchOut = await driver.withParallelSimulatedCuts(tasks);
          pairResults = batchOut.map((o) => o.result);
        } else {
          pairResults = [];
          for (let i = 0; i < topPairs.length; i++) {
            const pr = topPairs[i];
            if (pr.ubRisk / pr.combinedCost <= bestPairRatio) break;
            const testCuts = [...greedyCuts, pr.c, pr.d];
            const { cypher, params } = buildAffectedQuery(pairDirtyLists[i], useUnbounded);
            pairResults.push(
              await driver.withSimulatedCuts(
                testCuts,
                (q) => q(cypher, params),
                hintsForCuts(testCuts, cutFromMap)
              )
            );
          }
        }

        for (let i = 0; i < pairResults.length; i++) {
          const pr = topPairs[i];
          const dirtyList = pairDirtyLists[i];
          const survived = new Set<string>();
          for (const row of pairResults[i].rows) {
            const r = parseRow(
              row,
              nodeCache,
              edgeCache,
              costSpecs,
              options?.riskWeights,
              unweighted,
              options?.runtimeTelemetry
            );
            if (r) survived.add(r.key);
          }
          let riskGain = 0;
          for (const p of dirtyList) {
            if (!survived.has(p.key)) riskGain += p.riskWeight;
          }
          const ratio = riskGain / pr.combinedCost;
          if (
            ratio > bestPairRatio + 1e-9 ||
            (Math.abs(ratio - bestPairRatio) <= 1e-9 && riskGain > bestPairGain)
          ) {
            bestPairRatio = ratio;
            bestPairGain = riskGain;
            // Lead with the lower-cost cut (or higher affected count on tie) that is active on curLive
            const cActive = activeByCut.has(pr.c);
            const dActive = activeByCut.has(pr.d);
            if (cActive && dActive) {
              const costC = costSpecs.get(pr.c)?.effectiveCost ?? Infinity;
              const costD = costSpecs.get(pr.d)?.effectiveCost ?? Infinity;
              bestPairLead = costC <= costD ? pr.c : pr.d;
            } else {
              bestPairLead = cActive ? pr.c : dActive ? pr.d : null;
            }
          }
        }
      }

      if (bestPairGain > 0 && bestPairLead) {
        selectedZeroGainCid = bestPairLead;
      } else {
        // Stage 2: Min-Cost Dinic Residual Cut-Set Guidance Phi_w(c)
        const phiByCut = new Map<string, number>();
        for (const [k, p] of curLive.entries()) {
          const dRes = dinicByPair.get(k);
          if (!dRes || dRes.unremediable || dRes.maxFlow <= 0) continue;
          const contrib = p.riskWeight / dRes.maxFlow;
          for (const cid of dRes.saturatedCutIds) {
            if (greedySet.has(cid)) continue;
            const spec = costSpecs.get(cid);
            if (!spec || !Number.isFinite(spec.effectiveCost)) continue;
            const w = unweighted ? 1 : spec.effectiveCost;
            phiByCut.set(cid, (phiByCut.get(cid) ?? 0) + contrib / w);
          }
        }

        let bestPhi = -1;
        let bestStretch = -1;
        let bestSev = -1;
        const zeroGainPool = new Set<string>([...activeByCut.keys(), ...phiByCut.keys()]);

        for (const cid of zeroGainPool) {
          if (greedySet.has(cid)) continue;
          const spec = costSpecs.get(cid);
          const edge = cutSampleEdge.get(cid);
          if (!spec || !edge || !Number.isFinite(spec.effectiveCost)) continue;

          const phi = phiByCut.get(cid) ?? 0;
          let stretch = 0;
          const cache = getCache(cid);
          for (const p of activeByCut.get(cid) ?? []) {
            const wit = cache.witnesses.get(p.key);
            if (wit) stretch += Math.max(0, wit.hops - p.hops);
          }
          const sev = SEVERITY_RANK[edge.severity];
          if (
            phi > bestPhi + 1e-9 ||
            (Math.abs(phi - bestPhi) <= 1e-9 && stretch > bestStretch) ||
            (Math.abs(phi - bestPhi) <= 1e-9 && stretch === bestStretch && sev > bestSev)
          ) {
            bestPhi = phi;
            bestStretch = stretch;
            bestSev = sev;
            selectedZeroGainCid = cid;
          }
        }
      }

      if (selectedZeroGainCid && selectedZeroGainCid !== best.cid) {
        const chosenEdge = cutSampleEdge.get(selectedZeroGainCid);
        const chosenSpec = costSpecs.get(selectedZeroGainCid);
        const chosenAff = activeByCut.get(selectedZeroGainCid) ?? [...curLive.values()];
        if (chosenEdge && chosenSpec) {
          const ev = await evaluateCandidate(selectedZeroGainCid, chosenAff, greedyCuts, greedySet);
          best = {
            cid: selectedZeroGainCid,
            edge: chosenEdge,
            spec: chosenSpec,
            ratio: unweighted ? ev.pathsBroken : ev.riskBroken / chosenSpec.effectiveCost,
            riskBroken: ev.riskBroken,
            pathsBroken: ev.pathsBroken,
            toxicBroken: ev.toxicBroken,
            rawCount: chosenAff.length,
            deadKeys: ev.deadKeys,
            affected: chosenAff,
          };
        }
      }
    }

    // 5. Commit winning cut & apply Corollary 1c Zero-Query State Transition!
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

    const exposurePctAfter = countExposurePct(curLive, new Set(), unremediableMap);
    steps.push({
      step: stepNum,
      cutId: best.cid,
      title: best.edge.remediationTitle,
      remediationKind: resolveRemediationKind(best.edge),
      patch: best.edge.remediationPatch,
      sourceFile: best.edge.sourceFile,
      sourceLine: best.edge.sourceLine,
      pathsBrokenThisStep: best.pathsBroken,
      pathsRemainingAfter: curLive.size + unremediableMap.size,
      reachablePairsAfter: curLive.size + unremediableMap.size,
      exposurePctAfter,
      effectiveCost: best.spec.effectiveCost,
      riskEliminatedThisStep: Number(best.riskBroken.toFixed(4)),
      riskPerCostRatio: Number(best.ratio.toFixed(4)),
      isVirtualPatch: best.spec.isVirtualPatch,
      phase: best.spec.isVirtualPatch ? 'immediate-virtual-patch' : 'permanent-root-fix',
      mitigationConfidence: resolveMitigationConfidence(best.edge),
    });
  }

  // Remaining curLive pairs after MAX_STEPS still count toward residual risk
  const finalRemainingCount = curLive.size + unremediableMap.size;
  const totalRiskAfter =
    [...curLive.values()].reduce((s, p) => s + p.riskWeight, 0) +
    [...unremediableMap.values()].reduce((s, p) => s + p.riskWeight, 0);

  const immediateVirtualPatches = steps.filter((s) => s.isVirtualPatch);

  // 6. Stage 3: Backward Redundancy Pruning via Relate MVCC (always builds inclusion-minimal permanentMinimalCut!)
  const shouldPrune =
    steps.length > 1 && (objective === 'min-cost' || options?.pruneRedundantCuts !== false);
  let permanentMinimalCut: CostAwareMinimalCutStep[] = [...steps];

  if (shouldPrune) {
    // Check candidate removals: prioritize dropping virtual patches first, then highest-cost cuts first!
    const keptCutIds = steps.map((s) => s.cutId);
    const stepByCut = new Map(steps.map((s) => [s.cutId, s]));
    const dropOrder = [...keptCutIds].sort((a, b) => {
      const sa = stepByCut.get(a)!;
      const sb = stepByCut.get(b)!;
      if (sa.isVirtualPatch !== sb.isVirtualPatch) return sa.isVirtualPatch ? -1 : 1;
      if (sb.effectiveCost !== sa.effectiveCost) return sb.effectiveCost - sa.effectiveCost;
      return sa.step - sb.step;
    });

    const activeSet = new Set(keptCutIds);
    const extractRemainingCount = (res: RelateQueryResult): number => {
      if (res.rows.length > 0 && res.rows[0].remainingPaths !== undefined) {
        return Number(res.rows[0].remainingPaths);
      }
      if (res.rows.length > 0 && res.rows[0].reachablePairs !== undefined) {
        return Number(res.rows[0].reachablePairs);
      }
      return res.rows.length;
    };

    for (const candidateDrop of dropOrder) {
      if (activeSet.size <= 1) break;
      const trialCuts = [...baseCutIds, ...keptCutIds.filter((c) => activeSet.has(c) && c !== candidateDrop)];
      const checkRes = await driver.withSimulatedCuts(
        trialCuts,
        (q) => q(countRemainingQuery),
        hintsForCuts(trialCuts, cutFromMap)
      );
      const mvccRemaining = extractRemainingCount(checkRes);
      const exactRemaining = computeExactUnboundedReachability(
        nodeCache.values(),
        edgeCache.values(),
        trialCuts,
        { mode: 'count-only' }
      ).reachablePairs;
      if (mvccRemaining <= finalRemainingCount && exactRemaining <= finalRemainingCount) {
        activeSet.delete(candidateDrop);
      }
    }

    const prunedRaw = steps
      .filter((s) => activeSet.has(s.cutId))
      .map((s, idx) => ({
        ...s,
        step: idx + 1,
        phase: s.isVirtualPatch ? ('immediate-virtual-patch' as const) : ('permanent-root-fix' as const),
      }));
    permanentMinimalCut =
      prunedRaw.length < steps.length
        ? replayStepPrefixMetrics(prunedRaw, baseCutIds, nodeCache, edgeCache, {
            unweighted,
            riskWeights: options?.riskWeights,
            runtimeTelemetry: options?.runtimeTelemetry,
          })
        : prunedRaw;
  }

  let finalSteps = objective === 'min-cost' ? permanentMinimalCut : steps;

  // KubeCut v3: Optional Anytime Risk-Integral Optimal Sequencing (exact subset-risk oracle + exact prefix replay!)
  if (options?.sequenceObjective === 'anytime-risk-integral' && finalSteps.length > 1) {
    const evaluateSubsetRisk = createExactGraphSubsetRiskEvaluator(
      nodeCache,
      edgeCache,
      baseCutIds,
      {
        unweighted,
        riskWeights: options?.riskWeights,
        runtimeTelemetry: options?.runtimeTelemetry,
      }
    );
    const seqCmp = sequenceAnytimeRiskIntegral(finalSteps, totalRiskBefore, undefined, {
      evaluateSubsetRisk,
    });
    const byCut = new Map(finalSteps.map((s) => [s.cutId, s]));
    const reordered: CostAwareMinimalCutStep[] = [];
    for (const st of seqCmp.orderedSteps) {
      const orig = byCut.get(st.cutId);
      if (orig) {
        reordered.push({ ...orig, step: reordered.length + 1 });
      }
    }
    if (reordered.length === finalSteps.length) {
      finalSteps = replayStepPrefixMetrics(reordered, baseCutIds, nodeCache, edgeCache, {
        unweighted,
        riskWeights: options?.riskWeights,
        runtimeTelemetry: options?.runtimeTelemetry,
      });
    }
  }

  const totalCost = Number(
    finalSteps.reduce((acc, s) => acc + (Number.isFinite(s.effectiveCost) ? s.effectiveCost : 0), 0).toFixed(4)
  );

  return {
    objective,
    steps: finalSteps,
    immediateVirtualPatches,
    permanentMinimalCut,
    totalCost,
    totalRiskBefore: Number(totalRiskBefore.toFixed(4)),
    totalRiskAfter: Number(totalRiskAfter.toFixed(4)),
    unremediablePairIds: [...unremediableMap.keys()],
    elapsedMs: Number((performance.now() - start).toFixed(3)),
  };
}

/**
 * Transaction-scoped RelateDriver wrapper used inside a single open MVCC speculative transaction.
 * Because Relate 1.5.0 does not support nested begin()/SAVEPOINT, simulated cuts inside an already-open
 * speculative transaction use endpoint-anchored :ATTACK <-> :CUT_EDGE edge swapping on `txQuery`,
 * and the enclosing speculative transaction rolls everything back atomically in O(1)!
 */
class TxScopedCutDriver implements RelateDriver {
  constructor(
    private readonly txQuery: (
      cypher: string,
      params?: Record<string, unknown>
    ) => Promise<RelateQueryResult>
  ) {}

  async query(cypher: string, params?: Record<string, unknown>): Promise<RelateQueryResult> {
    return this.txQuery(cypher, params);
  }

  async executeBatch(
    statements: Array<{ cypher: string; params?: Record<string, unknown> }>
  ): Promise<number> {
    const t0 = performance.now();
    for (const stmt of statements) {
      await this.txQuery(stmt.cypher, stmt.params);
    }
    return Number((performance.now() - t0).toFixed(2));
  }

  async withSimulatedCuts<T>(
    cutIds: string[],
    fn: (
      cutQuery: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>
    ) => Promise<T>,
    hints?: SimulatedCutHints
  ): Promise<T> {
    if (cutIds.length === 0) {
      return fn((cypher, params) => this.txQuery(cypher, params));
    }
    const useAnchored = Boolean(hints?.fromIds && hints.fromIds.length > 0);
    const hideCypher = useAnchored
      ? CYPHER_QUERIES.simulatedCutHideAnchored
      : CYPHER_QUERIES.simulatedCutHideScan;
    const restoreCypher = useAnchored
      ? CYPHER_QUERIES.simulatedCutRestoreAnchored
      : CYPHER_QUERIES.simulatedCutRestoreScan;
    const params = useAnchored ? { fromIds: hints!.fromIds, cutIds } : { cutIds };

    await this.txQuery(hideCypher, params);
    try {
      return await fn((cypher, p) => this.txQuery(cypher, p));
    } finally {
      await this.txQuery(restoreCypher, params);
    }
  }

  async close(): Promise<void> {
    // Lifecycle owned by enclosing withSpeculativeTransaction
  }
}

export interface ZeroDaySimulationQuery {
  cveId?: string;
  purlPrefix?: string;
  pkgName?: string;
  versionRange?: string;
  exploitClass: 'RCE' | 'CONTAINER_ESCAPE' | 'K8S_CLUSTER_NET_RCE';
  virtualPatchOnly?: boolean;
  workloadIds?: string[];
  costOverrides?: Record<string, number>;
}

/**
 * Simulates an unpatched Zero-Day CVE against matching workloads inside ONE speculative
 * Relate MVCC transaction (`withSpeculativeTransaction` -> guaranteed `ROLLBACK`),
 * injecting virtual `remediable: false` zero-day edges + missing compensating virtual-patch
 * gates, solving via Cost-Weighted Safe-CELF, and leaving ZERO mutations on the `.rl` store.
 */
export async function simulateZeroDayVirtualPatch(
  driver: RelateDriver,
  nodeCache: Map<string, GraphNode>,
  edgeCache: Map<string, GraphEdge>,
  query: ZeroDaySimulationQuery
): Promise<ZeroDayVirtualPatchReport> {
  const start = performance.now();
  const cveId = query.cveId ?? 'CVE-0DAY-SIMULATED';

  // 1. Resolve matching workloads via explicit IDs, Plane-B SBOM query, or in-memory metadata fallback
  const affectedWorkloadIds = new Set<string>(query.workloadIds ?? []);

  if (affectedWorkloadIds.size === 0 && (query.purlPrefix || query.pkgName)) {
    try {
      const sbomRes = await driver.query(CYPHER_QUERIES.queryWorkloadsByPurlPrefix, {
        purlPrefix: query.purlPrefix ?? '__no_prefix__',
        pkgName: query.pkgName ?? '__no_pkg__',
      });
      for (const row of sbomRes.rows) {
        if (row.workloadId) affectedWorkloadIds.add(String(row.workloadId));
      }
    } catch {
      // Plane-B :SbomEntity may not be populated on K8s-only stores; fall back cleanly
    }

    // In-memory metadata/summary fallback
    if (affectedWorkloadIds.size === 0) {
      const needle = (query.pkgName ?? query.purlPrefix ?? '').toLowerCase();
      if (needle) {
        for (const n of nodeCache.values()) {
          if (n.label !== 'Workload') continue;
          const hay = `${n.name} ${n.summary} ${JSON.stringify(n.metadata)}`.toLowerCase();
          if (hay.includes(needle)) affectedWorkloadIds.add(n.id);
        }
      }
    }
  }

  const targetWorkloads = [...affectedWorkloadIds]
    .map((id) => nodeCache.get(id))
    .filter((n): n is GraphNode => Boolean(n));

  if (targetWorkloads.length === 0) {
    return {
      cveId,
      purlPattern: query.purlPrefix ?? query.pkgName,
      exploitClass: query.exploitClass,
      affectedWorkloadIds: [],
      exposedPathsBefore: 0,
      exposedPathsAfter: 0,
      exposureBeforePct: 0,
      exposureAfterPct: 0,
      virtualPatchSteps: [],
      unremediablePairIds: [],
      mitigationConfidence: 'EXACT_GRAPH_CUT',
      elapsedMs: Number((performance.now() - start).toFixed(3)),
    };
  }

  // Clone caches locally so we never mutate caller's caches
  const simNodes = new Map<string, GraphNode>(nodeCache);
  const simEdges = new Map<string, GraphEdge>(edgeCache);
  const virtualNodesToCreate: GraphNode[] = [];
  const virtualEdgesToCreate: GraphEdge[] = [];
  const bypassEdgeIdsToHide: Array<{ id: string; fromId: string }> = [];

  const ensureVirtualNode = (node: GraphNode) => {
    if (!simNodes.has(node.id)) {
      simNodes.set(node.id, node);
      virtualNodesToCreate.push(node);
    }
  };

  let vSeq = 0;
  const addVirtualEdge = (edge: GraphEdge) => {
    simEdges.set(edge.id, edge);
    virtualEdgesToCreate.push(edge);
  };

  const defaultWorkerNode =
    [...simNodes.values()].find((n) => n.label === 'Node') ?? null;

  for (const wl of targetWorkloads) {
    // If this graph already models the exact CVE edge on this workload (e.g., pre-compiled
    // CVE-gated ExposureGate/RuntimeGate), mark it unpatchable zero-day without duplicating a second gate!
    const existingCveEdges = [...simEdges.values()].filter(
      (e) => e.cveId === cveId && (e.from === wl.id || e.to === wl.id)
    );
    if (existingCveEdges.length > 0) {
      for (const existing of existingCveEdges) {
        simEdges.set(existing.id, {
          ...existing,
          remediable: false,
          patchAvailable: false,
          remediationCost: Number.POSITIVE_INFINITY,
        });
      }
      continue;
    }

    if (query.exploitClass === 'RCE') {
      ensureVirtualNode({
        id: 'entry:internet',
        label: 'EntryPoint',
        kind: 'Internet',
        name: 'internet',
        namespace: 'external',
        tierZero: false,
        isEntryPoint: true,
        internetExposed: true,
        riskScore: 100,
        summary: 'Public Internet Entry',
        sourceFile: 'zero-day-sim',
        sourceLine: 0,
        metadata: { external: true },
      });

      // If a direct entry:internet -> wl edge exists without an ExposureGate, temporarily route it through the virtual-patch gate
      for (const e of [...simEdges.values()]) {
        if (e.from === 'entry:internet' && e.to === wl.id) {
          bypassEdgeIdsToHide.push({ id: e.id, fromId: e.from });
          simEdges.delete(e.id);
        }
      }

      const gateId = `gate:0day-rce:${wl.id}`;
      ensureVirtualNode({
        id: gateId,
        label: 'ExposureGate',
        kind: 'ExposureGate',
        name: `vpatch-gate-${wl.name}`,
        namespace: wl.namespace,
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 90,
        summary: `Zero-day RCE virtual-patch gate for ${wl.namespace}/${wl.name} (${cveId})`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
        metadata: { zeroDaySim: true, cveId },
      });

      const vpatchCutId = `vpatch:netpol:${wl.namespace}/${wl.name}`;
      addVirtualEdge({
        id: `zd_e_${++vSeq}`,
        from: 'entry:internet',
        to: gateId,
        kind: 'EXPOSES_WORKLOAD',
        layer: 'exposure',
        technique: 'Internet Ingress / NetworkPolicy Virtual-Patch Gate',
        mitreId: 'T1190',
        severity: 'CRITICAL',
        weight: 1,
        remediable: true,
        cutId: vpatchCutId,
        remediationKind: 'apply-network-policy',
        remediationTitle: `Apply NetworkPolicy / WAF virtual patch isolating ${wl.namespace}/${wl.name} from ${cveId}`,
        remediationSummary: `Blocks external exploit reachability to ${wl.namespace}/${wl.name} while upstream fix for ${cveId} is unavailable.`,
        remediationPatch: `apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: vpatch-${wl.name}\n  namespace: ${wl.namespace}\nspec:\n  podSelector:\n    matchLabels:\n      app: ${wl.name}\n  policyTypes: ["Ingress"]`,
        reason: `External traffic reaches ${wl.namespace}/${wl.name} without a restricting NetworkPolicy/WAF rule.`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
        resourceRef: `${wl.kind}/${wl.namespace}/${wl.name}`,
        remediationCost: 4.0,
        cutCategory: 'virtual-patch',
        patchAvailable: true,
        isVirtualPatch: true,
      });

      addVirtualEdge({
        id: `zd_e_${++vSeq}`,
        from: gateId,
        to: wl.id,
        kind: 'CVE_EXPLOIT_RCE',
        layer: 'vulnerability',
        technique: `Zero-Day Remote Code Execution (${cveId})`,
        mitreId: 'T1190',
        severity: 'CRITICAL',
        weight: 1,
        remediable: false,
        cutId: `zeroday:${cveId}:${wl.id}`,
        remediationKind: 'upgrade-package',
        remediationTitle: `Unpatched Zero-Day ${cveId} (no vendor fix available)`,
        remediationSummary: `Zero-day ${cveId} has patchAvailable=false; compensating virtual patch required.`,
        remediationPatch: `# No upstream fix available for ${cveId}`,
        reason: `Unpatched zero-day ${cveId} grants RCE on ${wl.namespace}/${wl.name}.`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
        resourceRef: `${wl.kind}/${wl.namespace}/${wl.name}`,
        remediationCost: Number.POSITIVE_INFINITY,
        cutCategory: 'software-patch',
        patchAvailable: false,
        isVirtualPatch: false,
        cveId,
        inKev: true,
        cvss: 9.8,
      });
    } else if (query.exploitClass === 'K8S_CLUSTER_NET_RCE') {
      const podNetId = 'entry:cluster-pod-network';
      ensureVirtualNode({
        id: podNetId,
        label: 'EntryPoint',
        kind: 'ClusterPodNetwork',
        name: 'cluster-pod-network',
        namespace: 'cluster',
        tierZero: false,
        isEntryPoint: true,
        internetExposed: false,
        riskScore: 85,
        summary: 'Cluster Pod Network (East-West Admission Webhook Reachability)',
        sourceFile: 'zero-day-sim',
        sourceLine: 0,
        metadata: { external: true, zeroDaySim: true },
      });

      const gateId = `gate:0day-webhook:${wl.id}`;
      ensureVirtualNode({
        id: gateId,
        label: 'ExposureGate',
        kind: 'ExposureGate',
        name: `webhook-gate-${wl.name}`,
        namespace: wl.namespace,
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 95,
        summary: `Admission webhook :8443 virtual-patch gate for ${wl.namespace}/${wl.name} (${cveId})`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
        metadata: { zeroDaySim: true, cveId },
      });

      addVirtualEdge({
        id: `zd_e_${++vSeq}`,
        from: podNetId,
        to: gateId,
        kind: 'EXPOSES_WORKLOAD',
        layer: 'exposure',
        technique: 'Cluster Pod Network Webhook Exposure (:8443)',
        mitreId: 'T1190',
        severity: 'CRITICAL',
        weight: 1,
        remediable: true,
        cutId: `vpatch:netpol-8443:${wl.namespace}/${wl.name}`,
        remediationKind: 'apply-network-policy',
        remediationTitle: `Restrict ingress on port 8443 for ${wl.namespace}/${wl.name} via NetworkPolicy`,
        remediationSummary: `Isolates validating admission webhook :8443 to kube-apiserver only (virtual patch for ${cveId}).`,
        remediationPatch: `apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: restrict-webhook-8443-${wl.name}\n  namespace: ${wl.namespace}\nspec:\n  podSelector:\n    matchLabels:\n      app: ${wl.name}\n  policyTypes: ["Ingress"]`,
        reason: `Any pod in the cluster pod network can reach webhook port 8443 on ${wl.namespace}/${wl.name}.`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
        resourceRef: `${wl.kind}/${wl.namespace}/${wl.name}`,
        remediationCost: 4.0,
        cutCategory: 'virtual-patch',
        patchAvailable: true,
        isVirtualPatch: true,
      });

      addVirtualEdge({
        id: `zd_e_${++vSeq}`,
        from: gateId,
        to: wl.id,
        kind: 'CVE_CLUSTER_NETWORK_RCE',
        layer: 'vulnerability',
        technique: `Zero-Day Cluster-Network Admission Webhook RCE (${cveId})`,
        mitreId: 'T1190',
        severity: 'CRITICAL',
        weight: 1,
        remediable: false,
        cutId: `zeroday:${cveId}:${wl.id}`,
        remediationKind: 'upgrade-package',
        remediationTitle: `Unpatched Zero-Day ${cveId} (no vendor fix available)`,
        remediationSummary: `Zero-day ${cveId} has patchAvailable=false; NetworkPolicy port-8443 virtual patch required.`,
        remediationPatch: `# No upstream fix available for ${cveId}`,
        reason: `Unpatched zero-day ${cveId} allows RCE via cluster-internal admission webhook.`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
        resourceRef: `${wl.kind}/${wl.namespace}/${wl.name}`,
        remediationCost: Number.POSITIVE_INFINITY,
        cutCategory: 'software-patch',
        patchAvailable: false,
        isVirtualPatch: false,
        cveId,
        inKev: false,
        cvss: 9.8,
      });
    } else {
      // CONTAINER_ESCAPE (e.g., runc / kernel zero-day)
      let hostNode = defaultWorkerNode;
      if (!hostNode) {
        const tzNodeRootId = 'tz:node-root';
        ensureVirtualNode({
          id: tzNodeRootId,
          label: 'CrownJewel',
          kind: 'NodeRoot',
          name: 'node-root',
          namespace: 'cluster',
          tierZero: true,
          isEntryPoint: false,
          internetExposed: false,
          riskScore: 95,
          summary: 'Tier Zero: Node Root',
          sourceFile: 'tier-zero',
          sourceLine: 0,
          metadata: {},
        });
        hostNode = {
          id: 'node:worker-node-1',
          label: 'Node',
          kind: 'WorkerNode',
          name: 'worker-node-1',
          namespace: 'cluster',
          tierZero: false,
          isEntryPoint: false,
          internetExposed: false,
          riskScore: 85,
          summary: 'Worker node hosting container workload',
          sourceFile: 'zero-day-sim',
          sourceLine: 0,
          metadata: { zeroDaySim: true },
        };
        ensureVirtualNode(hostNode);
        addVirtualEdge({
          id: `zd_e_${++vSeq}`,
          from: hostNode.id,
          to: tzNodeRootId,
          kind: 'NODE_ROOT_TAKEOVER',
          layer: 'container-escape',
          technique: 'Underlying Host Root Compromise',
          mitreId: 'T1611',
          severity: 'CRITICAL',
          weight: 1,
          remediable: false,
          cutId: 'node-iso:worker-node-1',
          remediationKind: 'none',
          remediationTitle: 'Host Compromise Impact',
          remediationSummary: 'Root execution on node constitutes Tier Zero compromise.',
          remediationPatch: '# Prevent escape upstream',
          reason: 'Root compromise on node yields host control.',
          sourceFile: 'zero-day-sim',
          sourceLine: 0,
          resourceRef: 'Node/worker-node-1',
        });
      }

      const gateId = `gate:0day-rt:${wl.id}`;
      ensureVirtualNode({
        id: gateId,
        label: 'RuntimeGate',
        kind: 'RuntimeGate',
        name: `runtime-mac-${wl.name}`,
        namespace: wl.namespace,
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 92,
        summary: `Runtime Seccomp/MAC virtual-patch gate for ${wl.namespace}/${wl.name} (${cveId})`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
        metadata: { zeroDaySim: true, cveId },
      });

      addVirtualEdge({
        id: `zd_e_${++vSeq}`,
        from: wl.id,
        to: gateId,
        kind: 'CVE_CONTAINER_ESCAPE',
        layer: 'vulnerability',
        technique: `Zero-Day Container Escape (${cveId})`,
        mitreId: 'T1611',
        severity: 'CRITICAL',
        weight: 1,
        remediable: false,
        cutId: `zeroday:${cveId}:${wl.id}`,
        remediationKind: 'upgrade-node-runtime',
        remediationTitle: `Unpatched Container Runtime Zero-Day ${cveId}`,
        remediationSummary: `Zero-day ${cveId} has patchAvailable=false; enforce Seccomp/AppArmor/UserNS defense-in-depth.`,
        remediationPatch: `# No runtime patch available yet for ${cveId}`,
        reason: `Unpatched container escape ${cveId} from ${wl.namespace}/${wl.name}.`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
        resourceRef: `${wl.kind}/${wl.namespace}/${wl.name}`,
        remediationCost: Number.POSITIVE_INFINITY,
        cutCategory: 'software-patch',
        patchAvailable: false,
        isVirtualPatch: false,
        cveId,
        inKev: false,
        cvss: 8.6,
      });

      addVirtualEdge({
        id: `zd_e_${++vSeq}`,
        from: gateId,
        to: hostNode.id,
        kind: 'RUNTIME_MAC_BYPASS',
        layer: 'container-escape',
        technique: 'Missing Seccomp/MAC/UserNS Runtime Hardening',
        mitreId: 'T1611',
        severity: 'HIGH',
        weight: 1,
        remediable: true,
        cutId: `vpatch:seccomp-mac:${wl.namespace}/${wl.name}`,
        remediationKind: 'enforce-runtime-mac',
        remediationTitle: `Enforce Seccomp RuntimeDefault, drop ALL caps & runAsNonRoot on ${wl.namespace}/${wl.name}`,
        remediationSummary: `Defense-in-depth runtime virtual patch mitigating container escape ${cveId} prior to node runtime upgrade.`,
        remediationPatch: `kubectl patch deployment ${wl.name} -n ${wl.namespace} --type=strategic -p '{"spec":{"template":{"spec":{"securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}}}}}}'`,
        reason: `Workload ${wl.namespace}/${wl.name} lacks Seccomp RuntimeDefault + dropped capabilities.`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
        resourceRef: `${wl.kind}/${wl.namespace}/${wl.name}`,
        remediationCost: 4.0,
        cutCategory: 'virtual-patch',
        patchAvailable: true,
        isVirtualPatch: true,
      });
    }
  }

  // Build updated cutFromMap for the simulated graph
  const simCutFromSets = new Map<string, Set<string>>();
  for (const e of simEdges.values()) {
    let s = simCutFromSets.get(e.cutId);
    if (!s) {
      s = new Set<string>();
      simCutFromSets.set(e.cutId, s);
    }
    s.add(e.from);
  }
  const simCutFromMap = new Map<string, string[]>();
  for (const [cid, set] of simCutFromSets.entries()) {
    simCutFromMap.set(cid, [...set]);
  }

  const runInsideTx = async (
    txQuery: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>
  ): Promise<ZeroDayVirtualPatchReport> => {
    // 1. Hide replaced direct exposure edges so virtual-patch gates interpose cleanly
    if (bypassEdgeIdsToHide.length > 0) {
      await txQuery(CYPHER_QUERIES.borrowDeleteEdgesAnchored, { rem: bypassEdgeIdsToHide });
    }

    // 2. Insert virtual zero-day nodes & edges inside uncommitted transaction
    if (virtualNodesToCreate.length > 0) {
      const nodeBlob = virtualNodesToCreate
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
      await txQuery(CYPHER_QUERIES.borrowUpsertNodesBlob, { blob: nodeBlob, rs: RS, us: US });
    }

    if (virtualEdgesToCreate.length > 0) {
      const edgeBlob = virtualEdgesToCreate
        .map((e) =>
          [
            sanitizeCell(e.id),
            sanitizeCell(e.from),
            sanitizeCell(e.to),
            sanitizeCell(e.cutId),
            e.remediable !== false ? '1' : '0',
          ].join(US)
        )
        .join(RS);
      await txQuery(CYPHER_QUERIES.ingestEdgesSlimBlob, { blob: edgeBlob, rs: RS, us: US });
    }

    // 3. Measure pre-virtual-patch exposed paths (unbounded when |V| > 128)
    const beforeQuery =
      simNodes.size > BOUNDED_CYPHER_HOP_LIMIT
        ? CYPHER_QUERIES.shortestPathsToTierZeroUnbounded
        : CYPHER_QUERIES.shortestPathsToTierZero;
    const beforeRes = await txQuery(beforeQuery);
    const { denomSet, denom } = computeDenominatorEntries(simNodes);
    const beforeEntries = new Set<string>();
    for (const r of beforeRes.rows) {
      const eid = String(r.entryId ?? '');
      if (denomSet.has(eid)) beforeEntries.add(eid);
    }
    const exposedPathsBefore = beforeRes.rows.length;
    const exposureBeforePct = Number(((Math.min(beforeEntries.size, denom) / denom) * 100).toFixed(1));

    // 4. Solve via Cost-Weighted Safe-CELF inside transaction-scoped driver
    const txDriver = new TxScopedCutDriver(txQuery);
    const cutResult = await runCostAwareMinimalCut(
      txDriver,
      simNodes,
      simEdges,
      simCutFromMap,
      null,
      {
        objective: 'triage',
        virtualPatchOnly: query.virtualPatchOnly ?? true,
        costOverrides: query.costOverrides,
        pruneRedundantCuts: true,
      }
    );

    const lastStep = cutResult.steps[cutResult.steps.length - 1];
    const exposedPathsAfter = lastStep
      ? lastStep.pathsRemainingAfter
      : cutResult.unremediablePairIds.length;
    const exposureAfterPct = lastStep
      ? lastStep.exposurePctAfter
      : exposedPathsAfter === 0
        ? 0
        : exposureBeforePct;

    const usesDefenseInDepth =
      query.exploitClass === 'CONTAINER_ESCAPE' &&
      cutResult.steps.some((s) => s.mitigationConfidence === 'DEFENSE_IN_DEPTH_HOST');

    return {
      cveId,
      purlPattern: query.purlPrefix ?? query.pkgName,
      exploitClass: query.exploitClass,
      affectedWorkloadIds: targetWorkloads.map((w) => w.id),
      exposedPathsBefore,
      exposedPathsAfter,
      exposureBeforePct,
      exposureAfterPct,
      virtualPatchSteps: cutResult.steps,
      unremediablePairIds: cutResult.unremediablePairIds,
      mitigationConfidence: usesDefenseInDepth ? 'DEFENSE_IN_DEPTH_HOST' : 'EXACT_GRAPH_CUT',
      elapsedMs: Number((performance.now() - start).toFixed(3)),
    };
  };

  // Prefer true MVCC speculative rollback transaction when available (NativeRelateDriver)
  if (driver.withSpeculativeTransaction) {
    return driver.withSpeculativeTransaction(runInsideTx, { timeoutMs: 5000 });
  }

  // Fallback for drivers without explicit MVCC begin/rollback (e.g. WASM): run & explicitly clean up in finally
  try {
    return await runInsideTx((c, p) => driver.query(c, p));
  } finally {
    if (virtualEdgesToCreate.length > 0) {
      await driver.query(CYPHER_QUERIES.borrowDeleteEdgesAnchored, {
        rem: virtualEdgesToCreate.map((e) => ({ id: e.id, fromId: e.from })),
      });
    }
    if (virtualNodesToCreate.length > 0) {
      await driver.query(CYPHER_QUERIES.borrowDeleteNodesAnchored, {
        nodeIds: virtualNodesToCreate.map((n) => n.id),
      });
    }
    if (bypassEdgeIdsToHide.length > 0) {
      const restored = bypassEdgeIdsToHide
        .map((h) => edgeCache.get(h.id))
        .filter((e): e is GraphEdge => Boolean(e));
      if (restored.length > 0) {
        const blob = restored
          .map((e) =>
            [
              sanitizeCell(e.id),
              sanitizeCell(e.from),
              sanitizeCell(e.to),
              sanitizeCell(e.cutId),
              e.remediable !== false ? '1' : '0',
            ].join(US)
          )
          .join(RS);
        await driver.query(CYPHER_QUERIES.ingestEdgesSlimBlob, { blob, rs: RS, us: US });
      }
    }
  }
}
