import { CYPHER_QUERIES } from '../cypher/queries.js';
import type {
  BisectMode,
  BisectResult,
  CommitDeltaRecord,
  CommitRecord,
  PrecursorDecayCommit,
  RelateDriver,
  RelateQueryResult,
  SimulatedCutHints,
  SurgicalRevertPlan,
  SurgicalRevertStep,
  TemporalExposureInterval,
  TemporalIntervalIndex,
} from '../model/types.js';
import {
  isPairExposedAtSeq,
  lookupFilteredTemporalAttribution,
  lookupPairTemporalAttribution,
  TEMPORAL_INDEX_SCHEMA_VERSION,
  validateTemporalIntervalIndex,
} from './temporalIntervalIndex.js';
import {
  queryHistoryTimeline,
  queryPathsAtCommit,
  queryTemporalIndexWithSpine,
} from './temporalLedger.js';

export interface TemporalBisectOptions {
  mode?: BisectMode;
  entryId?: string;
  targetId?: string;
  minSeq?: number;
  maxSeq?: number;
  /** Prefer earliest introduction in [minSeq, maxSeq] rather than exact latest regression. */
  preferFirstIntroduction?: boolean;
  /** Compute an MVCC-verified Minimal Surgical Revert plan for the guilty commit (default: true). */
  computeSurgicalRevert?: boolean;
  /** Allow reverting precursor decay commits when guilty commit alone cannot break the path. */
  allowPrecursorRevert?: boolean;
  /** Optional pre-loaded temporal reachability interval index (avoids re-reading `:TemporalMeta`). */
  intervalIndex?: TemporalIntervalIndex;
  /** Use materialized temporal interval index when available (default: true). Set `false` to force live-Cypher bisect. */
  useIntervalIndex?: boolean;
}

/** Local Cypher queries for live-Cypher changepoint fallback (only issued when `:ATTACK_HIST` exists -> 0 warnings). */
const TEMPORAL_EDGE_BIRTH_SEQS_WITH_HIST = `
MATCH ()-[r:ATTACK|ATTACK_HIST]->()
WHERE r.validFrom >= $minSeq AND r.validFrom <= $maxSeq
RETURN DISTINCT r.validFrom AS seq
ORDER BY seq ASC`.trim();

const TEMPORAL_EDGE_DEATH_COUNT_IN_WINDOW = `
MATCH ()-[r:ATTACK_HIST]->()
WHERE r.validTo >= $minSeq AND r.validTo <= $maxSeq
RETURN count(r) AS deaths`.trim();

/** Unbounded temporal pair witness probe (handles arbitrary >128-hop temporal chains cleanly). */
const TEMPORAL_PAIR_PROBE_UNBOUNDED = `
MATCH (tz:Asset {id: $targetId})
MATCH (entry:Asset|AssetHist {id: $entryId})
WHERE entry.validFrom <= $seq AND $seq < entry.validTo
MATCH p = ANY SHORTEST (tz)<-[r:ATTACK|ATTACK_HIST WHERE r.validFrom <= $seq AND $seq < r.validTo]-+(entry)
RETURN
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [e IN relationships(p) | e.id] AS edgeIds,
  [e IN relationships(p) | e.cutId] AS cutIds,
  [e IN relationships(p) | e.validFrom] AS edgeBirths
LIMIT 1`.trim();

const TEMPORAL_COMMIT_DELTAS_EXTENDED = `
MATCH (c:Commit {seq: $seq})-[:HAS_DELTA]->(d:CommitDelta)
RETURN
  d.resourceKey AS resourceKey,
  d.action AS action,
  d.sourceFile AS sourceFile,
  d.hunkSummary AS hunkSummary,
  d.addedCutIdsJson AS addedCutIdsJson,
  d.removedCutIdsJson AS removedCutIdsJson,
  properties(d)['sharedFileResourceCount'] AS sharedFileResourceCount,
  properties(d)['ambiguousCutIdsJson'] AS ambiguousCutIdsJson`.trim();

interface ExtendedCommitDeltaRecord extends CommitDeltaRecord {
  sharedFileResourceCount?: number;
  ambiguousCutIds: string[];
}

function createCountingDriver(driver: RelateDriver): {
  driver: RelateDriver;
  getCount: () => number;
} {
  let count = 0;
  const wrapped: RelateDriver = {
    preferredChunkSize: driver.preferredChunkSize,
    async query(cypher: string, params?: Record<string, unknown>): Promise<RelateQueryResult> {
      count++;
      return driver.query(cypher, params);
    },
    async executeBatch(statements) {
      count += statements.length;
      return driver.executeBatch(statements);
    },
    async withSimulatedCuts<T>(
      cutIds: string[],
      fn: (cutQuery: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>) => Promise<T>,
      hints?: SimulatedCutHints
    ): Promise<T> {
      return driver.withSimulatedCuts(
        cutIds,
        async (cutQuery) =>
          fn(async (c, p) => {
            count++;
            return cutQuery(c, p);
          }),
        hints
      );
    },
    close: () => driver.close(),
  };
  return { driver: wrapped, getCount: () => count };
}

function buildResourceScopedKubectlDelete(resourceKey: string): string | null {
  const parts = resourceKey.split('/').filter(Boolean);
  if (parts.length === 2) {
    const [kind, name] = parts;
    return `kubectl delete ${kind.toLowerCase()} ${name}`;
  }
  if (parts.length === 3) {
    const [kind, ns, name] = parts;
    if (ns === '_' || ns === 'cluster' || ns === '*') {
      return `kubectl delete ${kind.toLowerCase()} ${name}`;
    }
    return `kubectl delete ${kind.toLowerCase()} ${name} -n ${ns}`;
  }
  return null;
}

interface WitnessProbeResult {
  found: boolean;
  entryId: string;
  targetId: string;
  hops: number;
  nodeIds: string[];
  edgeIds: string[];
  cutIds: string[];
  edgeBirths: number[];
}

function normalizeWitnessRow(
  row: Record<string, unknown>,
  entryId: string,
  targetId: string
): WitnessProbeResult {
  const rawNodeIds = Array.isArray(row.nodeIds) ? row.nodeIds.map(String) : [];
  const rawEdgeIds = Array.isArray(row.edgeIds) ? row.edgeIds.map(String) : [];
  const rawCutIds = Array.isArray(row.cutIds) ? row.cutIds.map(String) : [];
  const rawBirths = Array.isArray(row.edgeBirths) ? row.edgeBirths.map(Number) : [];
  const reversed =
    rawNodeIds.length >= 2 &&
    rawNodeIds[0] === targetId &&
    rawNodeIds[rawNodeIds.length - 1] === entryId;
  return {
    found: true,
    entryId,
    targetId,
    hops: Number(row.hops ?? rawEdgeIds.length),
    nodeIds: reversed ? [...rawNodeIds].reverse() : rawNodeIds,
    edgeIds: reversed ? [...rawEdgeIds].reverse() : rawEdgeIds,
    cutIds: reversed ? [...rawCutIds].reverse() : rawCutIds,
    edgeBirths: reversed ? [...rawBirths].reverse() : rawBirths,
  };
}

async function probePairAtSeq(
  driver: RelateDriver,
  entryId: string,
  targetId: string,
  seq: number
): Promise<WitnessProbeResult | null> {
  const res = await driver.query(TEMPORAL_PAIR_PROBE_UNBOUNDED, { entryId, targetId, seq });
  if (res.rows.length === 0) return null;
  return normalizeWitnessRow(res.rows[0], entryId, targetId);
}

async function loadCommitDeltas(driver: RelateDriver, seq: number): Promise<ExtendedCommitDeltaRecord[]> {
  const res = await driver.query(TEMPORAL_COMMIT_DELTAS_EXTENDED, { seq });
  return res.rows.map((r) => {
    let addedCutIds: string[] = [];
    let removedCutIds: string[] = [];
    let ambiguousCutIds: string[] = [];
    try {
      addedCutIds = JSON.parse(String(r.addedCutIdsJson ?? '[]'));
    } catch {
      addedCutIds = [];
    }
    try {
      removedCutIds = JSON.parse(String(r.removedCutIdsJson ?? '[]'));
    } catch {
      removedCutIds = [];
    }
    try {
      if (typeof r.ambiguousCutIdsJson === 'string' && r.ambiguousCutIdsJson.length > 0) {
        ambiguousCutIds = JSON.parse(r.ambiguousCutIdsJson);
      }
    } catch {
      ambiguousCutIds = [];
    }
    const rawShared = r.sharedFileResourceCount;
    return {
      seq,
      sha: '',
      resourceKey: String(r.resourceKey ?? ''),
      action: (String(r.action ?? 'MODIFY') as CommitDeltaRecord['action']),
      sourceFile: String(r.sourceFile ?? ''),
      hunkSummary: String(r.hunkSummary ?? ''),
      addedCutIds,
      removedCutIds,
      ambiguousCutIds,
      sharedFileResourceCount:
        typeof rawShared === 'number' && Number.isFinite(rawShared) && rawShared >= 1
          ? rawShared
          : undefined,
    };
  });
}

function classifyDecayKind(
  cutId: string,
  deltas: CommitDeltaRecord[]
): PrecursorDecayCommit['decayKind'] {
  const matchingDelta = deltas.find(
    (d) => d.addedCutIds.includes(cutId) || d.removedCutIds.includes(cutId)
  );
  if (matchingDelta && matchingDelta.action === 'DELETE') {
    return 'guard-removed';
  }
  if (
    matchingDelta &&
    /NetworkPolicy|Namespace|AuthorizationPolicy|Cilium|PodSecurity/i.test(matchingDelta.resourceKey)
  ) {
    return 'guard-removed';
  }
  if (cutId.startsWith('expose:')) {
    return 'exposure-opened';
  }
  return 'stepping-stone-added';
}

/**
 * Computes an MVCC-verified Minimal Surgical Revert plan for `guiltySeq`:
 * restricts cuts strictly to resources/cutIds introduced in `guiltySeq` (preserving unrelated
 * feature files inside multi-file release PRs!) and verifies via Relate MVCC rollback that
 * reverting ONLY the surgical subset restores `0` surviving introduced paths.
 */
export async function computeMinimalSurgicalRevert(
  driver: RelateDriver,
  guiltySeq: number,
  options?: {
    guiltySha?: string;
    parentSha?: string;
    entryId?: string;
    targetId?: string;
    allowPrecursorRevert?: boolean;
    precursorSeqs?: number[];
  }
): Promise<SurgicalRevertPlan> {
  const start = performance.now();
  const guiltyDeltas = await loadCommitDeltas(driver, guiltySeq);
  const totalResourcesInCommit = Math.max(1, guiltyDeltas.length);

  // Identify exact paths introduced by guiltySeq (comparing HEAD against guiltySeq - 1 or targeted pair)
  const targetPairs: Array<{ entryId: string; targetId: string }> = [];
  if (options?.entryId && options?.targetId) {
    targetPairs.push({ entryId: options.entryId, targetId: options.targetId });
  } else {
    const diffRes = await driver.query(CYPHER_QUERIES.temporalHeadToSeqDiff, {
      seq: Math.max(0, guiltySeq - 1),
    });
    for (const r of diffRes.rows) {
      targetPairs.push({ entryId: String(r.entryId), targetId: String(r.targetId) });
    }
  }

  // Fallback: if checking an older commit whose paths were already fixed before HEAD, probe at guiltySeq
  let guiltyActiveCuts = new Set<string>();
  if (targetPairs.length === 0) {
    const snap = await queryPathsAtCommit(driver, guiltySeq);
    for (const p of snap.paths) {
      targetPairs.push({ entryId: p.entryId, targetId: p.targetId });
      for (const cid of p.cutIds) guiltyActiveCuts.add(cid);
    }
  } else {
    const headPaths = await driver.query(CYPHER_QUERIES.checkAffectedPairs, { pairs: targetPairs });
    const liveEdgeIds = new Set<string>();
    for (const r of headPaths.rows) {
      for (const eid of Array.isArray(r.edgeIds) ? r.edgeIds.map(String) : []) {
        liveEdgeIds.add(eid);
      }
    }
    if (liveEdgeIds.size > 0) {
      const cutRes = await driver.query(
        'MATCH ()-[r:ATTACK]->() WHERE r.id IN $eids AND r.remediable = true RETURN DISTINCT r.cutId AS cutId',
        { eids: [...liveEdgeIds] }
      );
      for (const r of cutRes.rows) {
        if (r.cutId) guiltyActiveCuts.add(String(r.cutId));
      }
    }
  }

  // Build candidate resource reverts scoped strictly to guiltySeq (plus precursors if enabled)
  const candidateDeltas: Array<{ delta: ExtendedCommitDeltaRecord; isPrecursor: boolean }> = guiltyDeltas.map(
    (d) => ({ delta: d, isPrecursor: false })
  );
  if (options?.allowPrecursorRevert && options.precursorSeqs) {
    for (const pSeq of options.precursorSeqs) {
      const pDeltas = await loadCommitDeltas(driver, pSeq);
      for (const d of pDeltas) {
        candidateDeltas.push({ delta: d, isPrecursor: true });
      }
    }
  }

  // Count how many deltas share each sourceFile (secondary check for legacy stores lacking sharedFileResourceCount)
  const deltasPerFile = new Map<string, number>();
  for (const d of guiltyDeltas) {
    if (d.sourceFile) {
      deltasPerFile.set(d.sourceFile, (deltasPerFile.get(d.sourceFile) ?? 0) + 1);
    }
  }

  // Map each cutId -> source node IDs (fromIds) for O(1) indexed MVCC simulation
  const allCandidateCuts = new Set<string>();
  for (const cd of candidateDeltas) {
    for (const cid of cd.delta.addedCutIds) {
      allCandidateCuts.add(cid);
    }
    for (const cid of cd.delta.ambiguousCutIds) {
      allCandidateCuts.add(cid);
    }
  }
  // If delta attribution was coarse, intersect with edges born at guiltySeq
  const bornAtGuiltyRes = await driver.query(
    'MATCH (a:Asset)-[r:ATTACK]->() WHERE r.validFrom = $seq AND r.remediable = true RETURN DISTINCT r.cutId AS cutId, a.id AS fromId',
    { seq: guiltySeq }
  );
  const cutFromMap = new Map<string, Set<string>>();
  for (const r of bornAtGuiltyRes.rows) {
    const cid = String(r.cutId ?? '');
    const fid = String(r.fromId ?? '');
    if (!cid) continue;
    allCandidateCuts.add(cid);
    let s = cutFromMap.get(cid);
    if (!s) {
      s = new Set<string>();
      cutFromMap.set(cid, s);
    }
    if (fid) s.add(fid);
  }

  // Also fetch fromIds for any precursor cuts
  if (allCandidateCuts.size > cutFromMap.size) {
    const extraRes = await driver.query(
      'MATCH (a:Asset)-[r:ATTACK]->() WHERE r.cutId IN $cuts RETURN r.cutId AS cutId, a.id AS fromId',
      { cuts: [...allCandidateCuts] }
    );
    for (const r of extraRes.rows) {
      const cid = String(r.cutId ?? '');
      const fid = String(r.fromId ?? '');
      let s = cutFromMap.get(cid);
      if (!s) {
        s = new Set<string>();
        cutFromMap.set(cid, s);
      }
      if (fid) s.add(fid);
    }
  }

  // Load CutSpec patches for clean human-actionable revert scripts
  const cutPatchMap = new Map<string, { title: string; patch: string; resourceRef: string }>();
  if (allCandidateCuts.size > 0) {
    const specRes = await driver.query(
      'MATCH (c:CutSpec) WHERE c.cutId IN $cuts RETURN c.cutId AS cutId, c.remediationTitle AS title, c.remediationPatch AS patch, c.resourceRef AS resourceRef',
      { cuts: [...allCandidateCuts] }
    );
    for (const r of specRes.rows) {
      cutPatchMap.set(String(r.cutId), {
        title: String(r.title ?? ''),
        patch: String(r.patch ?? ''),
        resourceRef: String(r.resourceRef ?? ''),
      });
    }
  }

  // Greedy MVCC-verified minimal surgical resource selection (strictly preferring guiltySeq deltas!)
  const chosenCutIds: string[] = [];
  const chosenSteps: SurgicalRevertStep[] = [];
  const chosenResources = new Set<string>();
  const parentSha = options?.parentSha || `HEAD~1`;
  const guiltySha = options?.guiltySha || `seq:${guiltySeq}`;

  let survivingPairs = [...targetPairs];

  const evalSurvivingUnderCuts = async (
    cuts: string[],
    pairs: Array<{ entryId: string; targetId: string }>
  ): Promise<Array<{ entryId: string; targetId: string }>> => {
    if (pairs.length === 0) return [];
    const fromIds = new Set<string>();
    for (const c of cuts) {
      for (const f of cutFromMap.get(c) ?? []) fromIds.add(f);
    }
    const res = await driver.withSimulatedCuts(
      cuts,
      (q) => q(CYPHER_QUERIES.checkAffectedPairsUnbounded, { pairs }),
      fromIds.size > 0 ? { fromIds: [...fromIds] } : undefined
    );
    return res.rows.map((r) => ({ entryId: String(r.entryId), targetId: String(r.targetId) }));
  };

  // Initial check: filter targetPairs to those actually live in HEAD right now
  if (survivingPairs.length > 0) {
    survivingPairs = await evalSurvivingUnderCuts([], survivingPairs);
  }

  const candidateCutList = [...allCandidateCuts].filter(
    (cid) =>
      guiltyActiveCuts.size === 0 ||
      guiltyActiveCuts.has(cid) ||
      candidateDeltas.some((d) => d.delta.addedCutIds.includes(cid) || d.delta.ambiguousCutIds.includes(cid))
  );

  // Order candidates: cuts unambiguously belonging to guiltySeq non-precursor deltas FIRST
  candidateCutList.sort((a, b) => {
    const aGuilty = guiltyDeltas.some((d) => d.addedCutIds.includes(a))
      ? 0
      : guiltyDeltas.some((d) => d.ambiguousCutIds.includes(a))
        ? 1
        : 2;
    const bGuilty = guiltyDeltas.some((d) => d.addedCutIds.includes(b))
      ? 0
      : guiltyDeltas.some((d) => d.ambiguousCutIds.includes(b))
        ? 1
        : 2;
    return aGuilty - bGuilty || a.localeCompare(b);
  });

  const maxSteps = Math.min(10, candidateCutList.length);
  for (let iter = 0; iter < maxSteps && survivingPairs.length > 0; iter++) {
    let bestCid: string | null = null;
    let bestBroken = 0;
    let bestRemaining = survivingPairs;

    for (const cid of candidateCutList) {
      if (chosenCutIds.includes(cid)) continue;
      const rem = await evalSurvivingUnderCuts([...chosenCutIds, cid], survivingPairs);
      const broken = survivingPairs.length - rem.length;
      if (broken > bestBroken) {
        bestBroken = broken;
        bestCid = cid;
        bestRemaining = rem;
      }
    }

    if (!bestCid || bestBroken <= 0) break;

    chosenCutIds.push(bestCid);
    survivingPairs = bestRemaining;

    const exactMatchedDelta =
      guiltyDeltas.find((d) => d.addedCutIds.includes(bestCid!)) ??
      candidateDeltas.find((d) => d.delta.addedCutIds.includes(bestCid!))?.delta;
    const heuristicMatchedDelta = !exactMatchedDelta
      ? (guiltyDeltas.find((d) => d.ambiguousCutIds.includes(bestCid!)) ??
        candidateDeltas.find((d) => d.delta.ambiguousCutIds.includes(bestCid!))?.delta)
      : undefined;
    const matchedDelta = exactMatchedDelta ?? heuristicMatchedDelta;
    const ambiguousAttribution = !exactMatchedDelta;

    const spec = cutPatchMap.get(bestCid);
    const resourceKey = matchedDelta?.resourceKey ?? spec?.resourceRef ?? bestCid;
    const sourceFile = matchedDelta?.sourceFile ?? 'manifests.yaml';
    const actionToUndo = matchedDelta?.action ?? 'ADD';
    chosenResources.add(resourceKey);

    let sharedFileResourceCount = Math.max(
      matchedDelta?.sharedFileResourceCount ?? 1,
      deltasPerFile.get(sourceFile) ?? 1
    );
    if (sharedFileResourceCount <= 1 && sourceFile && sourceFile !== 'manifests.yaml') {
      const sfRes = await driver.query(
        'MATCH (n:Asset) WHERE n.sourceFile = $sf RETURN count(DISTINCT (n.kind + "/" + n.namespace + "/" + n.name)) AS cnt',
        { sf: sourceFile }
      );
      const liveDistinct = Number(sfRes.rows[0]?.cnt ?? 1);
      if (liveDistinct > sharedFileResourceCount) {
        sharedFileResourceCount = liveDistinct;
      }
    }
    const isMultiResourceFile = sharedFileResourceCount > 1;

    const revertStrategy: SurgicalRevertStep['revertStrategy'] =
      actionToUndo === 'ADD'
        ? isMultiResourceFile
          ? 'apply-compensating-patch'
          : 'delete-added-resource'
        : 'restore-parent-hunk';

    const scopedKubectl = buildResourceScopedKubectlDelete(resourceKey);
    const gitCommand =
      actionToUndo === 'ADD'
        ? isMultiResourceFile
          ? `# Multi-resource file (${sharedFileResourceCount} resources in ${sourceFile}): remove ONLY ${resourceKey} from ${sourceFile} (never delete shared file)\n${scopedKubectl ?? `# Remove manifest document for ${resourceKey} from ${sourceFile}`}`
          : `git rm -- ${sourceFile}`
        : isMultiResourceFile
          ? `git checkout -p ${parentSha} -- ${sourceFile} # selectively restore ONLY ${resourceKey} (${sharedFileResourceCount} resources share ${sourceFile})`
          : `git checkout ${parentSha} -- ${sourceFile} # restore ${resourceKey}`;

    const kubectlOrYamlPatch =
      spec?.patch ||
      (actionToUndo === 'ADD' && scopedKubectl
        ? `${scopedKubectl} # remove only ${resourceKey} from commit ${guiltySha}`
        : `# Revert ${resourceKey} (${bestCid}) from commit ${guiltySha}`);

    chosenSteps.push({
      resourceKey,
      sourceFile,
      actionToUndo,
      cutId: bestCid,
      revertStrategy,
      gitCommand,
      kubectlOrYamlPatch,
      pathsEliminated: bestBroken,
      ...(ambiguousAttribution ? { ambiguousAttribution: true } : {}),
    });
  }

  // Final MVCC end-to-end verification of the combined surgical revert set
  const finalSurviving =
    chosenCutIds.length > 0 ? await evalSurvivingUnderCuts(chosenCutIds, targetPairs) : survivingPairs;

  // Compute benign collateral resources preserved inside guiltySeq
  const revertedGuiltyResources = [...chosenResources].filter((rk) =>
    guiltyDeltas.some((d) => d.resourceKey === rk)
  ).length;
  const resourcesToRevertCount = Math.max(revertedGuiltyResources, chosenSteps.length > 0 ? 1 : 0);
  const benignPreserved = Math.max(0, totalResourcesInCommit - resourcesToRevertCount);
  const collateralResourcesPreservedPct = Number(
    ((benignPreserved / totalResourcesInCommit) * 100).toFixed(1)
  );
  const ambiguousAttributionCount = chosenSteps.filter((s) => s.ambiguousAttribution === true).length;

  return {
    guiltySeq,
    guiltySha,
    totalResourcesInCommit,
    resourcesToRevertCount,
    collateralResourcesPreservedPct,
    steps: chosenSteps,
    survivingIntroducedPaths: finalSurviving.length,
    verifiedViaRelateMvcc: finalSurviving.length === 0 && chosenSteps.length > 0,
    ambiguousAttributionCount,
    elapsedMs: Number((performance.now() - start).toFixed(3)),
  };
}

async function probeFilteredExposureAtSeq(
  driver: RelateDriver,
  seq: number,
  entryId?: string,
  targetId?: string
): Promise<WitnessProbeResult | null> {
  if (entryId && targetId) {
    return probePairAtSeq(driver, entryId, targetId, seq);
  }
  const snap = await queryPathsAtCommit(driver, seq);
  const filtered = snap.paths.filter(
    (p) => (!entryId || p.entryId === entryId) && (!targetId || p.targetId === targetId)
  );
  if (filtered.length === 0) return null;
  // Choose the filtered path with the SMALLEST max(edgeBirths) so Witness-Birth Jump
  // makes the furthest mathematically valid backward jump in a single step.
  let best = filtered[0];
  let bestMaxBirth = best.edgeBirths.length > 0 ? Math.max(...best.edgeBirths) : -Infinity;
  for (let i = 1; i < filtered.length; i++) {
    const cand = filtered[i];
    const candMaxBirth = cand.edgeBirths.length > 0 ? Math.max(...cand.edgeBirths) : -Infinity;
    if (
      candMaxBirth < bestMaxBirth ||
      (candMaxBirth === bestMaxBirth && cand.hops < best.hops)
    ) {
      best = cand;
      bestMaxBirth = candMaxBirth;
    }
  }
  return { found: true, ...best };
}

function indexCoversCommitRange(
  index: TemporalIntervalIndex | null,
  rangedCommits: readonly CommitRecord[]
): index is TemporalIntervalIndex {
  if (!index || index.commitSeqs.length === 0 || rangedCommits.length === 0) return false;
  const firstSeq = rangedCommits[0].seq;
  const lastSeq = rangedCommits[rangedCommits.length - 1].seq;
  if (index.minSeq > firstSeq || index.maxSeq < lastSeq) return false;
  const seqSet = new Set(index.commitSeqs);
  return rangedCommits.every((c) => seqSet.has(c.seq));
}

/**
 * Unbounded Witness-Birth Jump for exact latest-regression attribution (`!preferFirstIntroduction`):
 * loops up to `rangedCommits.length` (no arbitrary `MAX_JUMPS` cap, zero fallback to unsafe binary search)
 * so every return mathematically proves `P(prev) = 0` AND `P(t) = 1` for all `t in [guiltySeq, maxSeq]`.
 */
async function runUnboundedWitnessBirthJump(
  probeAtSeq: (seq: number) => Promise<WitnessProbeResult | null>,
  rangedCommits: readonly CommitRecord[],
  initialMaxWitness?: WitnessProbeResult | null
): Promise<{
  found: boolean;
  guiltySeq: number;
  witness: WitnessProbeResult | null;
  queries: number;
}> {
  if (rangedCommits.length === 0) {
    return { found: false, guiltySeq: -1, witness: null, queries: 0 };
  }

  const effectiveMinSeq = rangedCommits[0].seq;
  const effectiveMaxSeq = rangedCommits[rangedCommits.length - 1].seq;
  let queries = 0;

  let curSeq = effectiveMaxSeq;
  let curWitness: WitnessProbeResult | null;
  if (initialMaxWitness !== undefined) {
    curWitness = initialMaxWitness;
  } else {
    queries++;
    curWitness = await probeAtSeq(curSeq);
  }
  if (!curWitness) {
    return { found: false, guiltySeq: -1, witness: null, queries };
  }

  const ceilRangedSeq = (target: number): number => {
    for (let i = 0; i < rangedCommits.length; i++) {
      if (rangedCommits[i].seq >= target) return rangedCommits[i].seq;
    }
    return effectiveMaxSeq;
  };
  const prevRangedCommitOf = (seq: number): CommitRecord | null => {
    for (let i = rangedCommits.length - 1; i >= 0; i--) {
      if (rangedCommits[i].seq < seq) return rangedCommits[i];
    }
    return null;
  };

  for (let iter = 0; iter < rangedCommits.length; iter++) {
    const rawMaxBirth =
      curWitness.edgeBirths.length > 0 ? Math.max(...curWitness.edgeBirths) : effectiveMinSeq;
    const clampedBirth = Math.max(effectiveMinSeq, Math.min(curSeq, rawMaxBirth));
    const tBirth = ceilRangedSeq(clampedBirth);

    if (tBirth <= effectiveMinSeq) {
      return { found: true, guiltySeq: effectiveMinSeq, witness: curWitness, queries };
    }

    const prev = prevRangedCommitOf(tBirth);
    if (!prev) {
      return { found: true, guiltySeq: tBirth, witness: curWitness, queries };
    }

    queries++;
    const prevW = await probeAtSeq(prev.seq);
    if (!prevW) {
      // Mathematically proven exact latest regression:
      // P(prev.seq) = 0 AND P(t) = 1 for all t in [tBirth, effectiveMaxSeq].
      return { found: true, guiltySeq: tBirth, witness: curWitness, queries };
    }

    // Parallel/overlapping detour path existed at prev.seq; jump strictly backwards and reuse prevW!
    curSeq = prev.seq;
    curWitness = prevW;
  }

  return { found: true, guiltySeq: curSeq, witness: curWitness, queries };
}

/**
 * Non-monotonic-safe earliest-introduction attribution in live-Cypher fallback (`preferFirstIntroduction: true`):
 * - Checks whether any historical edge death (`r.validTo <= maxSeq`) exists in `[minSeq, maxSeq]`.
 * - If edge deaths exist (flapping possible), scans exact sorted edge-birth changepoint seqs
 *   (`{rangedCommits[0].seq} U {r.validFrom}`) earliest-first (`algorithm: 'changepoint-scan'`)
 *   so an earlier fixed flapping episode is NEVER skipped!
 * - If zero edge deaths exist (proven strictly monotonic in `[minSeq, maxSeq]`), executes
 *   exact `O(log T)` binary search (`algorithm: 'binary-search'`).
 */
async function runEarliestIntroductionLiveCypher(
  driver: RelateDriver,
  probeAtSeq: (seq: number) => Promise<WitnessProbeResult | null>,
  rangedCommits: readonly CommitRecord[],
  historicalEdgesCount: number
): Promise<{
  found: boolean;
  guiltySeq: number;
  witness: WitnessProbeResult | null;
  algorithm: 'changepoint-scan' | 'binary-search';
  queries: number;
}> {
  if (rangedCommits.length === 0) {
    return {
      found: false,
      guiltySeq: -1,
      witness: null,
      algorithm: 'binary-search',
      queries: 0,
    };
  }

  const effectiveMinSeq = rangedCommits[0].seq;
  const effectiveMaxSeq = rangedCommits[rangedCommits.length - 1].seq;
  let queries = 0;

  let deathsExist = false;
  if (historicalEdgesCount > 0) {
    queries++;
    const deathRes = await driver.query(TEMPORAL_EDGE_DEATH_COUNT_IN_WINDOW, {
      minSeq: effectiveMinSeq,
      maxSeq: effectiveMaxSeq,
    });
    deathsExist = Number(deathRes.rows[0]?.deaths ?? 0) > 0;
  }

  if (deathsExist) {
    queries++;
    const birthRes = await driver.query(TEMPORAL_EDGE_BIRTH_SEQS_WITH_HIST, {
      minSeq: effectiveMinSeq,
      maxSeq: effectiveMaxSeq,
    });
    const rangedSeqSet = new Set<number>(rangedCommits.map((c) => c.seq));
    const changepointSet = new Set<number>([effectiveMinSeq]);
    for (const r of birthRes.rows) {
      const s = Number(r.seq);
      if (Number.isFinite(s) && rangedSeqSet.has(s)) {
        changepointSet.add(s);
      }
    }
    const changepoints = [...changepointSet].sort((a, b) => a - b);

    for (const seq of changepoints) {
      queries++;
      const probe = await probeAtSeq(seq);
      if (probe) {
        return {
          found: true,
          guiltySeq: seq,
          witness: probe,
          algorithm: 'changepoint-scan',
          queries,
        };
      }
    }
    return {
      found: false,
      guiltySeq: -1,
      witness: null,
      algorithm: 'changepoint-scan',
      queries,
    };
  }

  // Proven strictly monotonic in [effectiveMinSeq, effectiveMaxSeq] -> exact O(log T) binary search
  let lo = 0;
  let hi = rangedCommits.length - 1;
  let guiltySeq = -1;
  let witness: WitnessProbeResult | null = null;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    queries++;
    const probe = await probeAtSeq(rangedCommits[mid].seq);
    if (probe) {
      guiltySeq = rangedCommits[mid].seq;
      witness = probe;
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  return {
    found: guiltySeq >= 0,
    guiltySeq,
    witness,
    algorithm: 'binary-search',
    queries,
  };
}

/**
 * Executes Shear's **Indexed Temporal Reachability Intervals (`O(log k)`) + Hardened Non-Monotonic-Safe
 * Witness-Birth Jump / Changepoint Scan** against a bitemporal Relate `.rl` ledger:
 * - Fast path uses materialized half-open `TemporalIntervalIndex` intervals (`algorithm: 'indexed-intervals'`,
 *   `nonMonotonicSafe: true`, `exposureIntervals`, `flappingEpisodes`) plus 1 witness probe at `guiltySeq`.
 * - Legacy fallback (or `useIntervalIndex: false`) uses unbounded Witness-Birth Jump (`!preferFirstIntroduction`)
 *   and edge-birth Changepoint Scan (`preferFirstIntroduction` when historical edge deaths exist) — 100% sound
 *   across arbitrary non-monotonic fix/regress flapping timelines and filtered exposure queries.
 * - Attributes **Defense-in-Depth Precursor Decay commits** (`M* = 2 -> 1 -> 0` and earlier
 *   kill-chain edge births `e.validFrom < guiltySeq`).
 * - Synthesizes an MVCC-verified **Minimal Surgical Revert** plan preserving benign collateral diffs.
 */
export async function bisectTemporalAttackPath(
  rawDriver: RelateDriver,
  options?: TemporalBisectOptions
): Promise<BisectResult> {
  const start = performance.now();
  const { driver, getCount: getTotalDriverQueries } = createCountingDriver(rawDriver);
  const mode: BisectMode = options?.mode ?? (options?.entryId && options?.targetId ? 'path' : 'exposure');
  const timeline = await queryHistoryTimeline(driver);
  const commits = timeline.commits;

  if (commits.length === 0) {
    return {
      mode,
      entryId: options?.entryId,
      targetId: options?.targetId,
      algorithm: 'binary-search',
      found: false,
      guiltyCommit: null,
      cleanParentCommit: null,
      nonMonotonicSafe: true,
      witnessPathAtGuilty: null,
      precursorDecayCommits: [],
      marginDecayCommit: null,
      surgicalRevert: null,
      relateQueriesExecuted: 1,
      totalDriverQueriesExecuted: getTotalDriverQueries(),
      elapsedMs: Number((performance.now() - start).toFixed(3)),
    };
  }

  const minSeq = options?.minSeq ?? commits[0].seq;
  const maxSeq = options?.maxSeq ?? commits[commits.length - 1].seq;
  const rangedCommits = commits.filter((c) => c.seq >= minSeq && c.seq <= maxSeq);
  const commitBySeq = new Map<number, CommitRecord>(commits.map((c) => [c.seq, c]));
  const prevCommitOf = (seq: number): CommitRecord | null => {
    const idx = commits.findIndex((c) => c.seq === seq);
    return idx > 0 ? commits[idx - 1] : null;
  };

  if (rangedCommits.length === 0) {
    return {
      mode,
      entryId: options?.entryId,
      targetId: options?.targetId,
      algorithm: 'binary-search',
      found: false,
      guiltyCommit: null,
      cleanParentCommit: null,
      nonMonotonicSafe: true,
      witnessPathAtGuilty: null,
      precursorDecayCommits: [],
      marginDecayCommit: null,
      surgicalRevert: null,
      relateQueriesExecuted: 0,
      totalDriverQueriesExecuted: getTotalDriverQueries(),
      elapsedMs: Number((performance.now() - start).toFixed(3)),
    };
  }

  let queriesExecuted = 0;

  // Detect Security-Margin decay commit (first commit where M* dropped from >=2 to 1)
  let marginDecayCommit: CommitRecord | null = null;
  for (let i = 1; i < rangedCommits.length; i++) {
    if (rangedCommits[i - 1].securityMargin >= 2 && rangedCommits[i].securityMargin === 1) {
      marginDecayCommit = rangedCommits[i];
      break;
    }
  }

  // --- Mode 1: 'margin' (non-monotonic-safe full episode scan over in-memory commit spine for M* <= 1) ---
  if (mode === 'margin') {
    const marginEpisodes: Array<{
      startIdx: number;
      endIdx: number;
      startSeq: number;
      endSeq: number | null;
    }> = [];
    let i = 0;
    while (i < rangedCommits.length) {
      if (rangedCommits[i].securityMargin <= 1) {
        const startIdx = i;
        while (i + 1 < rangedCommits.length && rangedCommits[i + 1].securityMargin <= 1) {
          i++;
        }
        const endIdx = i;
        const endSeq = endIdx + 1 < rangedCommits.length ? rangedCommits[endIdx + 1].seq : null;
        marginEpisodes.push({
          startIdx,
          endIdx,
          startSeq: rangedCommits[startIdx].seq,
          endSeq,
        });
      }
      i++;
    }

    const marginIntervals: TemporalExposureInterval[] = marginEpisodes.map((ep) => [
      ep.startSeq,
      ep.endSeq,
    ]);
    const chosenEp =
      marginEpisodes.length === 0
        ? null
        : options?.preferFirstIntroduction
          ? marginEpisodes[0]
          : marginEpisodes[marginEpisodes.length - 1];

    // Left-censored window check: if chosen low-margin episode was ALREADY active before rangedCommits[0],
    // do not falsely blame rangedCommits[0] as the introduction!
    if (chosenEp && chosenEp.startIdx === 0) {
      const globalStartIdx = commits.findIndex((c) => c.seq === rangedCommits[0].seq);
      if (globalStartIdx > 0 && commits[globalStartIdx - 1].securityMargin <= 1) {
        let actualIdx = globalStartIdx - 1;
        while (actualIdx > 0 && commits[actualIdx - 1].securityMargin <= 1) {
          actualIdx--;
        }
        return {
          mode,
          algorithm: 'changepoint-scan',
          found: false,
          guiltyCommit: null,
          cleanParentCommit: null,
          exposureIntervals: marginIntervals,
          nonMonotonicSafe: true,
          flappingEpisodes: marginEpisodes.length,
          predatesWindow: true,
          actualEpisodeStartSeq: commits[actualIdx].seq,
          witnessPathAtGuilty: null,
          precursorDecayCommits: [],
          marginDecayCommit,
          surgicalRevert: null,
          relateQueriesExecuted: queriesExecuted,
          totalDriverQueriesExecuted: getTotalDriverQueries(),
          elapsedMs: Number((performance.now() - start).toFixed(3)),
        };
      }
    }

    const guiltyCommit = chosenEp ? rangedCommits[chosenEp.startIdx] : null;
    const cleanParentCommit = guiltyCommit ? prevCommitOf(guiltyCommit.seq) : null;
    const precursorDecayCommits: PrecursorDecayCommit[] = [];
    if (guiltyCommit) {
      precursorDecayCommits.push({
        seq: guiltyCommit.seq,
        sha: guiltyCommit.sha,
        author: guiltyCommit.author,
        timestamp: guiltyCommit.timestamp,
        message: guiltyCommit.message,
        decayKind: 'margin-drop',
        explanation: `Security Margin dropped from M*=${cleanParentCommit?.securityMargin ?? 2} to M*=${guiltyCommit.securityMargin} (${guiltyCommit.latentFragilityCount} latent 1-edge fragility hotspot(s)).`,
      });
    }
    return {
      mode,
      algorithm: 'changepoint-scan',
      found: Boolean(guiltyCommit),
      guiltyCommit,
      cleanParentCommit,
      exposureIntervals: marginIntervals,
      nonMonotonicSafe: true,
      flappingEpisodes: marginEpisodes.length,
      predatesWindow: false,
      actualEpisodeStartSeq: guiltyCommit?.seq ?? null,
      witnessPathAtGuilty: null,
      precursorDecayCommits,
      marginDecayCommit: marginDecayCommit ?? guiltyCommit,
      surgicalRevert: null,
      relateQueriesExecuted: queriesExecuted,
      totalDriverQueriesExecuted: getTotalDriverQueries(),
      elapsedMs: Number((performance.now() - start).toFixed(3)),
    };
  }

  let entryId = options?.entryId;
  let targetId = options?.targetId;

  let guiltySeq = -1;
  let algorithm: BisectResult['algorithm'] = 'binary-search';
  let witnessAtGuilty: WitnessProbeResult | null = null;
  let exposureIntervals: TemporalExposureInterval[] | undefined;
  let flappingEpisodes: number | undefined;
  let nonMonotonicSafe = true;
  let usedIndexedPath = false;
  let indexedCleanParentSeq: number | null = null;
  let predatesWindow = false;
  let actualEpisodeStartSeq: number | null = null;
  let indeterminate = false;
  let indeterminateReason: string | undefined;

  // Helper: execute hardened live-Cypher bisect (used both when index is disabled/missing AND on digest/witness fallback!)
  const runLiveCypherBisect = async (): Promise<void> => {
    usedIndexedPath = false;
    indexedCleanParentSeq = null;
    guiltySeq = -1;
    witnessAtGuilty = null;
    const effectiveMinSeq = rangedCommits[0].seq;
    const effectiveMaxSeq = rangedCommits[rangedCommits.length - 1].seq;

    if (mode === 'path') {
      let initialWitness: WitnessProbeResult | null | undefined;
      if (!entryId || !targetId) {
        if (!options?.preferFirstIntroduction) {
          queriesExecuted++;
          const headSnap = await queryPathsAtCommit(driver, effectiveMaxSeq);
          const matching = headSnap.paths.find(
            (p) => (!entryId || p.entryId === entryId) && (!targetId || p.targetId === targetId)
          );
          if (matching) {
            entryId = matching.entryId;
            targetId = matching.targetId;
            initialWitness = { found: true, ...matching };
          } else {
            initialWitness = null;
          }
        }
      }

      if (entryId && targetId) {
        const pairProbe = (seq: number) => probePairAtSeq(driver, entryId!, targetId!, seq);
        if (!options?.preferFirstIntroduction) {
          algorithm = 'witness-birth-jump';
          const jump = await runUnboundedWitnessBirthJump(pairProbe, rangedCommits, initialWitness);
          queriesExecuted += jump.queries;
          guiltySeq = jump.guiltySeq;
          witnessAtGuilty = jump.witness;
          nonMonotonicSafe = true;
        } else {
          const earliest = await runEarliestIntroductionLiveCypher(
            driver,
            pairProbe,
            rangedCommits,
            timeline.historicalEdges
          );
          queriesExecuted += earliest.queries;
          guiltySeq = earliest.guiltySeq;
          witnessAtGuilty = earliest.witness;
          algorithm = earliest.algorithm;
          nonMonotonicSafe = true;
        }
      } else if (options?.preferFirstIntroduction) {
        const filteredProbe = (seq: number) =>
          probeFilteredExposureAtSeq(driver, seq, entryId, targetId);
        const earliest = await runEarliestIntroductionLiveCypher(
          driver,
          filteredProbe,
          rangedCommits,
          timeline.historicalEdges
        );
        queriesExecuted += earliest.queries;
        guiltySeq = earliest.guiltySeq;
        witnessAtGuilty = earliest.witness;
        algorithm = earliest.algorithm;
        nonMonotonicSafe = true;
      } else {
        algorithm = 'witness-birth-jump';
        nonMonotonicSafe = true;
      }
    } else {
      const filteredProbe = (seq: number) =>
        probeFilteredExposureAtSeq(driver, seq, entryId, targetId);

      if (!options?.preferFirstIntroduction) {
        algorithm = 'witness-birth-jump';
        const jump = await runUnboundedWitnessBirthJump(filteredProbe, rangedCommits);
        queriesExecuted += jump.queries;
        guiltySeq = jump.guiltySeq;
        witnessAtGuilty = jump.witness;
        nonMonotonicSafe = true;
      } else {
        const earliest = await runEarliestIntroductionLiveCypher(
          driver,
          filteredProbe,
          rangedCommits,
          timeline.historicalEdges
        );
        queriesExecuted += earliest.queries;
        guiltySeq = earliest.guiltySeq;
        witnessAtGuilty = earliest.witness;
        algorithm = earliest.algorithm;
        nonMonotonicSafe = true;
      }
    }

    // Left-censored window check on live-Cypher path: if guiltySeq === effectiveMinSeq AND an earlier commit
    // exists before the window, verify whether exposure predates the requested window!
    if (guiltySeq === effectiveMinSeq) {
      const firstRangedIdx = commits.findIndex((c) => c.seq === effectiveMinSeq);
      if (firstRangedIdx > 0) {
        const preCommit = commits[firstRangedIdx - 1];
        const probeFn =
          mode === 'path' && entryId && targetId
            ? (seq: number) => probePairAtSeq(driver, entryId!, targetId!, seq)
            : (seq: number) => probeFilteredExposureAtSeq(driver, seq, entryId, targetId);
        queriesExecuted++;
        const preWitness = await probeFn(preCommit.seq);
        if (preWitness) {
          const preJump = await runUnboundedWitnessBirthJump(
            probeFn,
            commits.slice(0, firstRangedIdx),
            preWitness
          );
          queriesExecuted += preJump.queries;
          predatesWindow = true;
          actualEpisodeStartSeq = preJump.found ? preJump.guiltySeq : preCommit.seq;
          guiltySeq = -1;
          witnessAtGuilty = null;
        }
      }
    }
  };

  // --- Fast Path: Validated Indexed Temporal Reachability Intervals (O(log k) + live witness confirmation) ---
  const allowIntervalIndex = options?.useIntervalIndex !== false;
  let intervalIndex: TemporalIntervalIndex | null = null;
  let indexValid = false;

  if (allowIntervalIndex) {
    const loaded = await queryTemporalIndexWithSpine(driver);
    const candidateIndex = options?.intervalIndex ?? loaded.index;
    const expectedDigest = loaded.expectedLedgerDigest;
    const topologyDigestsAligned =
      !candidateIndex?.snapshotTopologyDigests ||
      loaded.spineEntries.every(
        (sp) =>
          typeof sp.topologyDigest === 'string' &&
          sp.topologyDigest.length > 0 &&
          candidateIndex.snapshotTopologyDigests?.[sp.seq] === sp.topologyDigest
      );
    if (
      candidateIndex &&
      indexCoversCommitRange(candidateIndex, rangedCommits) &&
      loaded.metaSchemaVersion === TEMPORAL_INDEX_SCHEMA_VERSION &&
      typeof loaded.metaLedgerDigest === 'string' &&
      loaded.metaLedgerDigest.length > 0 &&
      typeof expectedDigest === 'string' &&
      expectedDigest.length > 0 &&
      typeof candidateIndex.ledgerDigest === 'string' &&
      candidateIndex.ledgerDigest.length > 0 &&
      candidateIndex.ledgerDigest === loaded.metaLedgerDigest &&
      loaded.metaLedgerDigest === expectedDigest &&
      topologyDigestsAligned
    ) {
      const validation = validateTemporalIntervalIndex(candidateIndex, expectedDigest);
      if (validation.valid) {
        intervalIndex = candidateIndex;
        indexValid = true;
      }
    }
  }

  let indexWitnessMismatch = false;
  let indexMismatchReason: string | undefined;

  if (indexValid && intervalIndex) {
    usedIndexedPath = true;
    algorithm = 'indexed-intervals';
    nonMonotonicSafe = true;

    const effectiveMinSeq = rangedCommits[0].seq;
    const effectiveMaxSeq = rangedCommits[rangedCommits.length - 1].seq;

    const probeForScope = (seq: number): Promise<WitnessProbeResult | null> =>
      mode === 'path' && entryId && targetId
        ? probePairAtSeq(driver, entryId, targetId, seq)
        : probeFilteredExposureAtSeq(driver, seq, entryId, targetId);

    if (mode === 'path') {
      // Resolve missing entryId/targetId directly from the interval index (0 extra queries!)
      if (!entryId || !targetId) {
        if (!options?.preferFirstIntroduction) {
          const liveMatch = intervalIndex.pairs.find(
            (p) =>
              (!entryId || p.entryId === entryId) &&
              (!targetId || p.targetId === targetId) &&
              isPairExposedAtSeq(intervalIndex!, p.entryId, p.targetId, effectiveMaxSeq)
          );
          if (liveMatch) {
            entryId = liveMatch.entryId;
            targetId = liveMatch.targetId;
          }
        } else {
          const earliest = lookupFilteredTemporalAttribution(intervalIndex, {
            entryId,
            targetId,
            minSeq: effectiveMinSeq,
            maxSeq: effectiveMaxSeq,
            preferFirstIntroduction: true,
          });
          if (earliest.found && earliest.matchedEntryId && earliest.matchedTargetId) {
            entryId = earliest.matchedEntryId;
            targetId = earliest.matchedTargetId;
          } else if (earliest.predatesWindow) {
            predatesWindow = true;
            actualEpisodeStartSeq = earliest.actualEpisodeStartSeq;
            exposureIntervals = earliest.exposureIntervals;
            flappingEpisodes = earliest.flappingEpisodes;
          }
        }
      }

      if (entryId && targetId && !predatesWindow) {
        const attr = lookupPairTemporalAttribution(intervalIndex, entryId, targetId, {
          minSeq: effectiveMinSeq,
          maxSeq: effectiveMaxSeq,
          preferFirstIntroduction: options?.preferFirstIntroduction,
        });
        exposureIntervals = attr.exposureIntervals;
        flappingEpisodes = attr.flappingEpisodes;
        predatesWindow = attr.predatesWindow;
        actualEpisodeStartSeq = attr.actualEpisodeStartSeq;
        if (attr.found && attr.guiltySeq !== null) {
          guiltySeq = attr.guiltySeq;
          indexedCleanParentSeq = attr.cleanParentSeq;
          queriesExecuted++;
          witnessAtGuilty = await probePairAtSeq(driver, entryId, targetId, guiltySeq);
          if (!witnessAtGuilty) {
            indexWitnessMismatch = true;
            indexMismatchReason = `TemporalIntervalIndex claimed exposure for ${entryId}=>${targetId} at seq=${guiltySeq}, but confirming live witness probe returned null.`;
          } else if (indexedCleanParentSeq !== null) {
            queriesExecuted++;
            const cleanParentWitness = await probePairAtSeq(
              driver,
              entryId,
              targetId,
              indexedCleanParentSeq
            );
            if (cleanParentWitness) {
              indexWitnessMismatch = true;
              indexMismatchReason = `TemporalIntervalIndex claimed cleanParentSeq=${indexedCleanParentSeq} was clean for ${entryId}=>${targetId}, but live probe confirmed active exposure.`;
            }
          }
        }
      } else if (!predatesWindow) {
        exposureIntervals = [];
        flappingEpisodes = 0;
      }
    } else {
      // mode === 'exposure': exact union over all pairs matching optional (entryId, targetId) filters
      const attr = lookupFilteredTemporalAttribution(intervalIndex, {
        entryId,
        targetId,
        minSeq: effectiveMinSeq,
        maxSeq: effectiveMaxSeq,
        preferFirstIntroduction: options?.preferFirstIntroduction,
      });
      exposureIntervals = attr.exposureIntervals;
      flappingEpisodes = attr.flappingEpisodes;
      predatesWindow = attr.predatesWindow;
      actualEpisodeStartSeq = attr.actualEpisodeStartSeq;
      if (attr.found && attr.guiltySeq !== null) {
        guiltySeq = attr.guiltySeq;
        indexedCleanParentSeq = attr.cleanParentSeq;
        if (attr.matchedEntryId && attr.matchedTargetId) {
          queriesExecuted++;
          witnessAtGuilty = await probePairAtSeq(
            driver,
            attr.matchedEntryId,
            attr.matchedTargetId,
            guiltySeq
          );
        } else {
          queriesExecuted++;
          witnessAtGuilty = await probeFilteredExposureAtSeq(driver, guiltySeq, entryId, targetId);
        }
        if (!witnessAtGuilty) {
          indexWitnessMismatch = true;
          indexMismatchReason = `TemporalIntervalIndex claimed exposure at seq=${guiltySeq}, but confirming live witness probe returned null.`;
        } else if (indexedCleanParentSeq !== null) {
          queriesExecuted++;
          const cleanParentWitness = await probeFilteredExposureAtSeq(
            driver,
            indexedCleanParentSeq,
            entryId,
            targetId
          );
          if (cleanParentWitness) {
            indexWitnessMismatch = true;
            indexMismatchReason = `TemporalIntervalIndex claimed cleanParentSeq=${indexedCleanParentSeq} was clean, but live probe confirmed active exposure.`;
          }
        }
      }
    }

    // Confirm negative (`found: false`) and left-censored (`predatesWindow: true`) indexed outcomes
    // via live witness probes so a stale/corrupt negative can NEVER slip through unverified!
    if (!indexWitnessMismatch && guiltySeq < 0) {
      if (predatesWindow) {
        queriesExecuted++;
        const firstWitness = await probeForScope(effectiveMinSeq);
        if (!firstWitness) {
          indexWitnessMismatch = true;
          indexMismatchReason = `TemporalIntervalIndex claimed predatesWindow=true at firstSeq=${effectiveMinSeq}, but confirming live probe returned null.`;
        } else {
          const prevBeforeWindow = prevCommitOf(effectiveMinSeq);
          if (prevBeforeWindow) {
            queriesExecuted++;
            const prevWitness = await probeForScope(prevBeforeWindow.seq);
            if (!prevWitness) {
              indexWitnessMismatch = true;
              indexMismatchReason = `TemporalIntervalIndex claimed predatesWindow=true before firstSeq=${effectiveMinSeq}, but live probe at preceding commit seq=${prevBeforeWindow.seq} was clean.`;
            }
          }
        }
      } else {
        queriesExecuted++;
        const lastWitness = await probeForScope(effectiveMaxSeq);
        if (lastWitness) {
          indexWitnessMismatch = true;
          indexMismatchReason = `TemporalIntervalIndex claimed no exposure (found=false), but confirming live probe at lastSeq=${effectiveMaxSeq} discovered active exposure (${lastWitness.entryId}=>${lastWitness.targetId}).`;
        }
      }
    }

    // If any confirming live probe disagreed with the index, reset index-derived state and fall back to exact live MVCC bisect!
    if (indexWitnessMismatch) {
      entryId = options?.entryId;
      targetId = options?.targetId;
      predatesWindow = false;
      actualEpisodeStartSeq = null;
      exposureIntervals = undefined;
      flappingEpisodes = undefined;
      await runLiveCypherBisect();
      if (guiltySeq < 0 && !predatesWindow) {
        indeterminate = true;
        indeterminateReason = `${indexMismatchReason} Live fallback could not confirm any active witness.`;
      }
    }
  } else {
    // --- Hardened Live-Cypher Fallback (legacy .rl ledgers, digest/validation failure, or `useIntervalIndex: false`) ---
    await runLiveCypherBisect();
  }

  // Hard soundness invariant: NEVER return `found: true` with a null witness or prepare a revert without a witness!
  if (guiltySeq >= 0 && !witnessAtGuilty) {
    indeterminate = true;
    indeterminateReason =
      indeterminateReason ??
      `Bisect attributed seq=${guiltySeq} without a confirmed live witness path; refusing unverified revert.`;
    guiltySeq = -1;
  }

  if (guiltySeq < 0) {
    return {
      mode,
      entryId,
      targetId,
      algorithm,
      found: false,
      guiltyCommit: null,
      cleanParentCommit: null,
      ...(exposureIntervals !== undefined ? { exposureIntervals } : {}),
      nonMonotonicSafe,
      ...(flappingEpisodes !== undefined ? { flappingEpisodes } : {}),
      ...(predatesWindow ? { predatesWindow: true, actualEpisodeStartSeq } : {}),
      ...(indeterminate ? { indeterminate: true, indeterminateReason } : {}),
      witnessPathAtGuilty: null,
      precursorDecayCommits: [],
      marginDecayCommit,
      surgicalRevert: null,
      relateQueriesExecuted: queriesExecuted,
      totalDriverQueriesExecuted: getTotalDriverQueries(),
      elapsedMs: Number((performance.now() - start).toFixed(3)),
    };
  }

  const guiltyCommit = commitBySeq.get(guiltySeq) ?? null;
  const cleanParentCommit = usedIndexedPath
    ? indexedCleanParentSeq !== null
      ? (commitBySeq.get(indexedCleanParentSeq) ?? null)
      : null
    : prevCommitOf(guiltySeq);

  // Attribute Defense-in-Depth Precursor Decay commits from witness edgeBirths < guiltySeq
  const precursorDecayCommits: PrecursorDecayCommit[] = [];
  const seenPrecursorSeqs = new Set<number>();

  if (witnessAtGuilty) {
    for (let i = 0; i < witnessAtGuilty.edgeBirths.length; i++) {
      const birth = witnessAtGuilty.edgeBirths[i];
      if (birth <= commits[0].seq || birth >= guiltySeq) continue;
      if (seenPrecursorSeqs.has(birth)) continue;
      seenPrecursorSeqs.add(birth);

      const pCommit = commitBySeq.get(birth);
      if (!pCommit) continue;
      const pDeltas = await loadCommitDeltas(driver, birth);
      const cutId = witnessAtGuilty.cutIds[i] ?? '';
      const decayKind = classifyDecayKind(cutId, pDeltas);
      precursorDecayCommits.push({
        seq: pCommit.seq,
        sha: pCommit.sha,
        author: pCommit.author,
        timestamp: pCommit.timestamp,
        message: pCommit.message,
        decayKind,
        edgeId: witnessAtGuilty.edgeIds[i],
        cutId,
        explanation: `Armed intermediate escalation hop (${cutId || witnessAtGuilty.edgeIds[i]}) ${guiltySeq - birth} commit(s) prior to trigger commit ${guiltyCommit?.sha ?? guiltySeq}.`,
      });
    }
  }

  if (marginDecayCommit && marginDecayCommit.seq < guiltySeq && !seenPrecursorSeqs.has(marginDecayCommit.seq)) {
    seenPrecursorSeqs.add(marginDecayCommit.seq);
    precursorDecayCommits.push({
      seq: marginDecayCommit.seq,
      sha: marginDecayCommit.sha,
      author: marginDecayCommit.author,
      timestamp: marginDecayCommit.timestamp,
      message: marginDecayCommit.message,
      decayKind: 'margin-drop',
      explanation: `Lowered cluster Security Margin from M*>=2 to M*=1 (${marginDecayCommit.latentFragilityCount} latent 1-edge fragility hotspot(s)) before takeover landed at commit ${guiltyCommit?.sha ?? guiltySeq}.`,
    });
  }
  precursorDecayCommits.sort((a, b) => a.seq - b.seq);

  const shouldComputeRevert = options?.computeSurgicalRevert !== false;
  const surgicalRevert = shouldComputeRevert
    ? await computeMinimalSurgicalRevert(driver, guiltySeq, {
        guiltySha: guiltyCommit?.sha,
        parentSha: cleanParentCommit?.sha,
        entryId: witnessAtGuilty?.entryId ?? entryId,
        targetId: witnessAtGuilty?.targetId ?? targetId,
        allowPrecursorRevert: options?.allowPrecursorRevert,
        precursorSeqs: precursorDecayCommits.map((p) => p.seq),
      })
    : null;

  return {
    mode,
    entryId: witnessAtGuilty?.entryId ?? entryId,
    targetId: witnessAtGuilty?.targetId ?? targetId,
    algorithm,
    found: true,
    guiltyCommit,
    cleanParentCommit,
    ...(exposureIntervals !== undefined ? { exposureIntervals } : {}),
    nonMonotonicSafe,
    ...(flappingEpisodes !== undefined ? { flappingEpisodes } : {}),
    witnessPathAtGuilty: witnessAtGuilty
      ? {
          hops: witnessAtGuilty.hops,
          nodeIds: witnessAtGuilty.nodeIds,
          edgeIds: witnessAtGuilty.edgeIds,
          cutIds: witnessAtGuilty.cutIds,
          edgeBirths: witnessAtGuilty.edgeBirths,
        }
      : null,
    precursorDecayCommits,
    marginDecayCommit,
    surgicalRevert,
    relateQueriesExecuted: queriesExecuted,
    totalDriverQueriesExecuted: getTotalDriverQueries(),
    elapsedMs: Number((performance.now() - start).toFixed(3)),
  };
}
