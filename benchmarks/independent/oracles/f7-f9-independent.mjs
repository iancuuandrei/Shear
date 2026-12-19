// Independent re-check of F7b (zero-downtime containment), F7c (bridges + margins) and F9 (margins).
//
// Differences from benchmarks/independent/f7b-f7c-math-audit.mjs (earlier audit):
//  * F7b cut safety is classified HERE from the raw Hubble / Tetragon JSONL with a rule written down before
//    looking at Shear's verdicts, instead of calling core.computeTrafficCostAdjustment (which made the earlier
//    oracle partly circular: Shear's own safety classifier defined the feasible set).
//  * Entries are nodes with isEntryPoint (engine definition), not "every wl: node".
//  * F7c reports four bridge definitions side by side instead of re-defining the reference after the fact.
import * as core from '../../../packages/core/dist/index.js';
import * as O from './graph-oracles.mjs';

// ---------------- F7b ----------------
// A-priori safety rule (stated before inspecting Shear output):
//  1. A cut removing an edge entry->workload W is DISRUPTIVE if Hubble shows >= 1 forwarded flow into a pod of W;
//     disrupted RPS = forwarded flows into W / window seconds.
//  2. A cut on W's identity chain (automount / binding of an SA used by W) is
//       SAFE        if W is observed (Hubble or Tetragon events) and no SA-token read / kube-API flow is observed for W;
//       DISRUPTIVE  if an SA-token read or kube-API flow is observed for W;
//       UNOBSERVED  if W has no telemetry at all.
//  Regimes: STRICT excludes UNOBSERVED cuts (unknown impact is not zero impact); LENIENT allows them.
function telemetryByWorkload(topo) {
  const hub = topo.hubbleJsonl.split('\n').filter(Boolean).map((l) => JSON.parse(l));
  const tet = topo.tetragonJsonl.split('\n').filter(Boolean).map((l) => JSON.parse(l));
  return (wlName) => {
    const podMatch = (p) => typeof p === 'string' && p.startsWith(`${wlName}-`);
    const inbound = hub.filter((h) => podMatch(h.flow?.destination?.pod_name) && h.flow?.verdict === 'FORWARDED');
    const outbound = hub.filter((h) => podMatch(h.flow?.source?.pod_name));
    const kubeApi = outbound.filter((h) => /kube-apiserver|kubernetes|443/.test(JSON.stringify(h.flow?.destination ?? {}) + JSON.stringify(h.flow?.l4 ?? {})));
    const exec = tet.filter((t) => t.process_exec?.process?.pod?.workload === wlName || podMatch(t.process_exec?.process?.pod?.name)
      || t.process_kprobe?.process?.pod?.workload === wlName);
    const tokenRead = exec.some((t) => /serviceaccount\/token|secrets\/kubernetes\.io/.test(JSON.stringify(t)));
    return { inboundFlows: inbound.length, outboundFlows: outbound.length, kubeApiFlows: kubeApi.length, tetragonEvents: exec.length,
      observed: inbound.length + outbound.length + exec.length > 0, tokenRead };
  };
}

function classifyCuts(topo, windowSeconds = 1) {
  const g = topo.graph;
  const tel = telemetryByWorkload(topo);
  const wlName = (id) => id.split('/').pop();
  const users = (saId) => g.edges.filter((e) => e.to === saId && e.from.startsWith('wl:')).map((e) => e.from);
  const out = {};
  for (const cutId of [...new Set(g.edges.filter((e) => e.remediable !== false && e.cutId).map((e) => e.cutId))].sort()) {
    const edges = g.edges.filter((e) => e.cutId === cutId);
    let status = 'SAFE', disruptedRps = 0;
    const workloads = new Set();
    const why = [];
    for (const e of edges) {
      if (e.from.startsWith('entry:') && e.to.startsWith('wl:')) {
        const t = tel(wlName(e.to));
        workloads.add(e.to);
        if (t.inboundFlows > 0) { status = 'DISRUPTIVE'; disruptedRps += t.inboundFlows / windowSeconds; why.push(`${e.to}: ${t.inboundFlows} forwarded inbound flows`); }
        else if (!t.observed && status === 'SAFE') { status = 'UNOBSERVED'; why.push(`${e.to}: no telemetry`); }
        continue;
      }
      const wls = e.from.startsWith('wl:') ? [e.from] : e.from.startsWith('sa:') ? users(e.from) : [];
      for (const w of wls) {
        workloads.add(w);
        const t = tel(wlName(w));
        if (t.tokenRead || t.kubeApiFlows > 0) { status = 'DISRUPTIVE'; why.push(`${w}: SA token / kube-API use observed`); }
        else if (!t.observed && status !== 'DISRUPTIVE') { status = 'UNOBSERVED'; why.push(`${w}: no telemetry`); }
        else why.push(`${w}: observed, no SA token use`);
      }
    }
    out[cutId] = { status, disruptedRps, workloads: [...workloads], why };
  }
  return out;
}

function subsetOptimum(g, allowed) {
  const initial = O.reachablePairs(g);
  let best = { residual: initial.size, cuts: [] };
  for (let mask = 0; mask < 1 << allowed.length; mask++) {
    const S = allowed.filter((_, i) => mask >> i & 1);
    const r = O.reachablePairs(g, new Set(S)).size;
    if (r < best.residual || (r === best.residual && S.length < best.cuts.length)) best = { residual: r, cuts: S };
  }
  return { initialPairs: initial.size, ...best };
}

export async function f7b() {
  const { NativeRelateDriver } = await import('../../../packages/cli/dist/driver.js');
  const rows = [];
  for (const topo of core.generateF7MeshEbpfScenarios().zeroDowntimeTopologies) {
    const cls = classifyCuts(topo);
    const strictAllowed = Object.keys(cls).filter((c) => cls[c].status === 'SAFE');
    const lenientAllowed = Object.keys(cls).filter((c) => cls[c].status !== 'DISRUPTIVE');
    const strict = subsetOptimum(topo.graph, strictAllowed);
    const lenient = subsetOptimum(topo.graph, lenientAllowed);
    // SUT: Shear's strict zero-disruption plan (same invocation as the archived benchmark).
    const telemetry = core.parseRuntimeTelemetry([
      { filename: 'hubble.jsonl', content: topo.hubbleJsonl },
      { filename: 'tetragon.jsonl', content: topo.tetragonJsonl },
      { filename: 'falco.jsonl', content: topo.falcoJsonl },
    ], { windowSeconds: 1 });
    core.fuseRuntimeTelemetry(topo.graph, telemetry);
    const db = new NativeRelateDriver(':memory:');
    let plan = [];
    try {
      await core.ingestGraphToRelate(db, topo.graph, { includeFulltext: false, deduplicateCutSpecs: true });
      const zd = await new core.RelateAttackAnalyzer(db, topo.graph).runAudit({ computeMinimalCut: true, objective: 'min-cost',
        maxDisruptedRps: 0, strictZeroDisruption: true, availabilityRequirement: { maxDisruptedRps: 0, strictZeroDisruption: true },
        runtimeTelemetry: telemetry });
      plan = [...new Set(zd.minimalCutPlan.map((s) => s.cutId))];
    } finally { await db.close(); }
    const shearResidual = O.reachablePairs(topo.graph, new Set(plan)).size;
    const usesOnlyIndependentlySafe = plan.every((c) => cls[c]?.status === 'SAFE');
    rows.push({
      id: topo.id, initialPairs: strict.initialPairs,
      cutClassification: Object.fromEntries(Object.entries(cls).map(([k, v]) => [k, v.status])),
      strict: { feasibleToZero: strict.residual === 0, optimumResidual: strict.residual, optimumCuts: strict.cuts },
      lenient: { feasibleToZero: lenient.residual === 0, optimumResidual: lenient.residual, optimumCuts: lenient.cuts },
      fixtureExpectedZeroDowntimeCuts: topo.expectedZeroDowntimeCutIds,
      fixtureExpectedCutsResidual: O.reachablePairs(topo.graph, new Set(topo.expectedZeroDowntimeCutIds)).size,
      fixtureExpectedCutsStatuses: topo.expectedZeroDowntimeCutIds.map((c) => cls[c]?.status ?? 'n/a'),
      shearPlan: plan, shearResidual, shearUsesOnlyIndependentlySafeCuts: usesOnlyIndependentlySafe,
      shearMatchesStrictOptimum: usesOnlyIndependentlySafe && shearResidual === strict.residual,
      shearPlanMinimalCardinality: plan.length === strict.cuts.length,
    });
  }
  const n = rows.length;
  return {
    rule: 'A-priori cut-safety rule from raw Hubble/Tetragon JSONL (see source header); no Shear safety function used.',
    summary: {
      topologies: n,
      strictFeasibleToZero: rows.filter((r) => r.strict.feasibleToZero).length,
      lenientFeasibleToZero: rows.filter((r) => r.lenient.feasibleToZero).length,
      shearUsesOnlyIndependentlySafeCuts: rows.filter((r) => r.shearUsesOnlyIndependentlySafeCuts).length,
      shearMatchesStrictOptimumResidual: rows.filter((r) => r.shearMatchesStrictOptimum).length,
      shearMinimalCardinality: rows.filter((r) => r.shearPlanMinimalCardinality).length,
      fixtureExpectedPlanReachesZero: rows.filter((r) => r.fixtureExpectedCutsResidual === 0).length,
      fixtureExpectedPlanUsesUnobservedCut: rows.filter((r) => r.fixtureExpectedCutsStatuses.includes('UNOBSERVED')).length,
      meanStrictResidualPct: rows.reduce((a, r) => a + 100 * r.strict.optimumResidual / r.initialPairs, 0) / n,
    },
    rows,
  };
}

// ---------------- F7c ----------------
export function f7c() {
  const rows = [];
  for (const fx of core.generateF7MeshEbpfScenarios().dominatorMarginTopologies) {
    const g = fx.graph;
    const paths = O.witnessPaths(g);
    const d = core.computeAttackDominators(g.nodes, g.edges, paths);
    const shear = [...new Set(d.certifiedBridges.map((b) => b.cutId))].sort();
    const o = O.bridgeOracle(g);
    const expected = [...fx.expectedCertifiedBridgeCutIds].sort();
    const guards = core.extractLatentGuards(g);
    const margin = core.analyzeSecurityMargin(g, paths, guards).clusterMargin;
    const oracleMargin = O.exhaustiveMargin(g, guards);
    const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    rows.push({ id: fx.id, kind: fx.kind, activePairs: o.activePairs.length, shear, fixtureExpected: expected,
      edgeLevelOracle: o.edgeLevelBridges, cutLevelOracle: o.cutLevelBridges, maximalOracle: o.maximalBridges,
      shearEqualsFixture: eq(shear, expected), shearEqualsEdgeLevel: eq(shear, o.edgeLevelBridges),
      shearEqualsCutLevel: eq(shear, o.cutLevelBridges), fixtureEqualsMaximal: eq(expected, o.maximalBridges),
      fixtureEqualsEdgeLevel: eq(expected, o.edgeLevelBridges),
      guardsSupplied: guards.length, shearMargin: margin, exhaustiveMargin: oracleMargin, fixtureExpectedMargin: fx.expectedClusterMargin,
      shearMarginEqualsExhaustive: margin === oracleMargin, shearMarginEqualsFixture: margin === fx.expectedClusterMargin });
  }
  const c = (k) => rows.filter((r) => r[k]).length;
  return {
    note: 'Shear witnesses are BFS-shortest oracle paths; guards come from core.extractLatentGuards (input data, extraction not independently verified).',
    summary: { total: rows.length, shearEqualsFixture: c('shearEqualsFixture'), shearEqualsEdgeLevelOracle: c('shearEqualsEdgeLevel'),
      shearEqualsCutLevelOracle: c('shearEqualsCutLevel'), fixtureEqualsMaximalOracle: c('fixtureEqualsMaximal'),
      fixtureEqualsEdgeLevelOracle: c('fixtureEqualsEdgeLevel'), marginEqualsExhaustive: c('shearMarginEqualsExhaustive'),
      marginEqualsFixture: c('shearMarginEqualsFixture') },
    rows,
  };
}

// ---------------- F9 margins ----------------
export async function f9() {
  const { NativeRelateDriver } = await import('../../../packages/cli/dist/driver.js');
  const rows = [];
  for (const sc of core.generateF9IdpGuardrailScenarios()) {
    if (!Number.isFinite(sc.expectedMinMargin)) continue;
    const g = core.compileClusterGraph(sc.id, sc.inputs);
    const db = new NativeRelateDriver(':memory:');
    try {
      await core.ingestGraphToRelate(db, g, { includeFulltext: false, slim: true });
      const audit = await new core.RelateAttackAnalyzer(db, g).runAudit({ computeMinimalCut: false, maxChokeCandidates: 0 });
      const guards = core.extractLatentGuards(g);
      const shear = core.analyzeSecurityMargin(g, audit.paths, guards).clusterMargin;
      const bfsPairs = O.reachablePairs(g).size;
      const exhaustive = guards.length <= 18 ? O.exhaustiveMargin(g, guards, audit.paths.map((p) => p.entryId)) : null;
      rows.push({ id: sc.id, expectedReachable: sc.expectedReachable, expectedMinMargin: sc.expectedMinMargin,
        relatePaths: audit.paths.length, bfsReachablePairs: bfsPairs, guards: guards.length, guardKinds: [...new Set(guards.map((x) => x.guardKind))],
        shearMargin: shear, exhaustiveMargin: exhaustive, shearEqualsExhaustive: shear === exhaustive,
        lowerBoundMet: Number.isFinite(shear) ? shear >= sc.expectedMinMargin : shear === Infinity });
    } finally { await db.close(); }
  }
  return {
    note: 'Exhaustive guard-subset enumeration over core.extractLatentGuards output (guards are INPUT data). Exhaustive margin uses all graph edges as live (engine definition) with entries = isEntryPoint nodes plus audit path entries.',
    summary: { checked: rows.length, shearEqualsExhaustive: rows.filter((r) => r.shearEqualsExhaustive).length,
      lowerBoundMet: rows.filter((r) => r.lowerBoundMet).length },
    rows,
  };
}
