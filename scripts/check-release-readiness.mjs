// Read archived evidence only. No imports from benchmark runners or scanner packages.
import assert from 'node:assert/strict';
import { readFileSync, realpathSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { renderEvidence } from './check-benchmark-evidence.mjs';

const root = new URL('../', import.meta.url);
const sha = /^[a-f0-9]{40}$/;
const v3 = ['v3-latest', 'v3-head-to-head', 'v3-wasm-parity'];
const optional = ['coupled-choices', 'rbac-proposals', 'rbac-proposal-oracle'];
const sum = (rows, key) => rows.reduce((a, r) => a + count(r[key]), 0);
const tally = (rows, key, value = true) => rows.filter(r => r[key] === value).length;
const pct = (n, d) => Number((100 * (n / d)).toFixed(1));

function count(n) {
  assert(Number.isSafeInteger(n) && n >= 0, 'Invalid count');
  return n;
}

function rows(list, size, key) {
  assert(Array.isArray(list) && list.length === size && size > 0, 'Unexpected row count');
  if (key) {
    assert(list.every(r => typeof r[key] === 'string' && r[key].trim()), 'Missing ' + key);
    assert.equal(new Set(list.map(r => r[key])).size, size, 'Duplicate ' + key);
  }
  return list;
}

function check(record, expected) {
  for (const [k, v] of Object.entries(expected)) assert.deepEqual(record[k], v, 'Inconsistent ' + k);
}

function scores(s, n, details, detected = 'detected', correct = 'correct') {
  if (details !== undefined) {
    const totals = { tp: 0, tn: 0, fp: 0, fn: 0 };
    for (const r of rows(details, n, 'id')) {
      assert(typeof r.expected === 'boolean' && typeof r[detected] === 'boolean');
      const match = r.expected === r[detected];
      assert.equal(r[correct], match);
      totals[(match ? 't' : 'f') + (r[detected] ? 'p' : 'n')]++;
    }
    check(s, totals);
  }
  assert.equal(count(s.tp) + count(s.tn) + count(s.fp) + count(s.fn), n);
  check(s, { correct: s.tp + s.tn, accuracyPct: pct(s.tp + s.tn, n) });
  if ('total' in s) assert.equal(s.total, n);
  return { total: n, correct: s.correct, fp: s.fp, fn: s.fn };
}

function firstWave({ suites: s }) {
  const a = s.accuracy30Native;
  assert.equal(a.totalScenarios, 30);
  const native = scores(a.relate, 30, rows(a.results, 30), 'relateDetected', 'relateCorrect');
  const wasm = s.accuracy30Wasm;
  assert(count(wasm.correct) <= 30);
  check(wasm, { total: 30, accuracyPct: pct(wasm.correct, 30) });
  assert.equal(s.kubescape.totalCases, 79);
  return { native, wasmCorrect: wasm.correct, kubescapeFixtures: scores(s.kubescape.relate, 79),
    scaleTiers: rows(s.scaling, 7).length };
}

function firstComparison({ benchmarks: b }) {
  const table = b.combined206StandardK8s;
  for (const key of ['kubecut', 'trivy', 'kubescape', 'kubeLinter', 'polaris']) {
    assert.equal(table[key].total, 206);
    scores(table[key], 206);
  }
  return { combined: scores(table.kubecut, 206), aggregateOnly: true };
}

function secondWave({ suites: s }) {
  const a = s.suite13SbomCve.vexBench;
  const b = s.suite14ZeroDayVirtualPatch;
  const c = s.suite15CicdGitOps.crossPlane20;
  for (const r of rows(b.scenarios, 12, 'id')) {
    assert(Number.isFinite(r.residualExposurePct) && r.residualExposurePct >= 0 && r.residualExposurePct <= 100);
    assert.equal(r.solvedToZero, r.residualExposurePct === 0);
  }
  const solved = tally(b.scenarios, 'solvedToZero');
  check(b, { totalScenarios: 12, solvedToZeroCount: solved, virtualPatchSuccessPct: pct(solved, 12) });
  return { vex: scores(a, 75), filtered: scores(a.tierZeroEscalationFilter, 75), solved, scenarios: 12,
    crossPlane: scores(c, 20, rows(c.details, 20)), scaleTiers: rows(s.suite16HyperscaleAndBorrow.tiers, 3).length,
    federationTiers: rows(s.suite17Federation, 4).length };
}

function secondComparison({ protocols: p }) {
  const a = p.f1CveAlertReductionAndReachability;
  const b = p.f2ZeroDayVirtualPatching;
  const c = p.f3CicdSupplyChain.f3bCrossPlaneSupplyChain20;
  const images = a.realSnapshotSummary;
  check(p.f5PipelineColdLatency, { imagesBenchmarked: count(images.imagesScanned), totalPackages: count(images.totalPackages) });
  for (const r of rows(a.comparators, 8, 'policy')) scores(r.labeled60Pairs, 60);
  assert.equal(b.totalUnpatchableScenarios, 12);
  const t = b.tools.kubecutV2MvccVirtualPatch;
  assert(count(t.solvedToZero) <= 12);
  assert.equal(t.successPct, pct(t.solvedToZero, 12));
  const unsupported = [];
  for (const tool of ['zizmor', 'actionlint']) {
    const supported = c[tool + 'CrossPlaneSupport'];
    assert.equal(typeof supported, 'boolean');
    if (!supported) unsupported.push(tool);
  }
  return { images: images.imagesScanned, imagesFailed: count(images.imagesFailed), unsupportedCrossPlane: unsupported,
    solved: t.solvedToZero, scenarios: 12, crossPlane: scores(c.kubecutV2, 20) };
}

function reference(r) {
  const a = r.seededExhaustive;
  assert.deepEqual(a.seeds, [1, 256]);
  assert.equal(count(a.optimal) + count(a.infeasible), 256);
  const instances = rows(r.independentMip.instances, 8);
  assert(instances.every(x => ['optimal', 'budget', 'infeasible'].includes(x.shearStatus)));
  assert(['optimal', 'budget', 'infeasible'].includes(r.boundedSearch.status));
  const matches = instances.filter(x => x.shearStatus === 'optimal' &&
    count(x.optimum) === x.shearCost && x.shearLowerBound === x.optimum).length;
  const services = rows(r.independentServices.cases, 5);
  return { exhaustive: 256, optimal: a.optimal, infeasible: a.infeasible, mipInstances: instances.length,
    mipMatches: matches, monolithicBudgetStops: services.filter(x => x.monolithic.status === 'budget').length, boundedStatus: r.boundedSearch.status };
}

function samples(r, size, modes) {
  const n = count(r.repetitions);
  for (const row of rows(r.results, size)) {
    for (const mode of modes) {
      const values = rows(row.samplesMs[mode], n);
      assert(values.every(t => Number.isFinite(t) && t >= 0), 'Invalid timing');
      const median = [...values].sort((a, b) => a - b)[Math.floor(n / 2)];
      assert.equal(Number(median.toFixed(3)), row.medianMs[mode], 'Inconsistent median');
    }
  }
  return { rows: size, samplesPerMode: n, modes };
}

function applicability(r) {
  const files = rows(r.files, 36, 'file');
  const rejected = {};
  for (const f of files) {
    assert(Array.isArray(f.fullBundleTasks) && typeof f.rawAcceptedWithDefaultNamespace === 'boolean'
      && typeof f.rawAccepted === 'boolean' && /^[a-f0-9]{64}$/.test(f.fixtureSha256));
    if (!f.rawAcceptedWithDefaultNamespace) {
      assert(['unresolved-external-role-ref', 'aggregation-rule'].includes(f.rejectionCategory));
      rejected[f.rejectionCategory] = (rejected[f.rejectionCategory] ?? 0) + 1;
    }
  }
  const tasks = files.flatMap(f => f.fullBundleTasks);
  assert(tasks.length && tasks.every(t => ['optimal', 'infeasible', 'budget'].includes(t.status)));
  const summary = { files: files.length, rawAcceptedFiles: tally(files, 'rawAccepted'),
    rawAcceptedWithDefaultNamespaceFiles: tally(files, 'rawAcceptedWithDefaultNamespace'),
    failClosedRejections: rejected, fullBundleTasks: tasks.length, fullBundleOptimal: tally(tasks, 'status', 'optimal'),
    fullBundleInfeasible: tally(tasks, 'status', 'infeasible'), fullBundleBudget: tally(tasks, 'status', 'budget'),
    fullBundleNonRbacDocsVerifiedByteIdentical: sum(files, 'fullBundleNonRbacDocsPreserved'),
    recordedUpstreamCommitFiles: files.filter(f => /^[a-f0-9]{12,40}$/.test(f.commitSha)).length };
  check(r.summary, summary);
  return { ...summary, fullUpstreamCommitFiles: files.filter(f => sha.test(f.commitSha)).length };
}

function decisions(r, n) {
  assert(typeof r.versions.apiserver === 'string' && r.versions.apiserver.length > 0);
  for (const k of ['etcdSha256', 'kube-apiserverSha256']) assert(/^[a-f0-9]{64}$/.test(r[k]));
  for (const stage of rows(r.result, n, 'stage')) {
    assert(count(stage.queries) > 0 && count(stage.mismatches) <= stage.queries);
    assert.equal(count(stage.allowed) + count(stage.denied), stage.queries);
  }
  return { apiserver: r.versions.apiserver, stages: n, decisions: sum(r.result, 'queries'),
    mismatches: sum(r.result, 'mismatches') };
}

function choices(r) {
  assert.equal(r.quick, false);
  assert(/^[a-f0-9]{64}$/.test(r.inputsSha256));
  const groups = [r.syntheticAndExample, r.manifestPairsWithSyntheticContracts];
  const all = rows(r.decisions, 265, 'id');
  for (const decision of all) {
    assert(digest.test(decision.decisionSha256));
    assert(['optimal', 'infeasible'].includes(decision.status));
    if (decision.status === 'optimal') {
      count(decision.cost);
      assert(/^[1-9]\d*$/.test(decision.count));
    } else check(decision, { cost: null, count: '0' });
  }
  const scale = all.at(-1);
  check(scale, { id: 'independent-64', subsets: 0, cost: 64, count: String(2n ** 64n) });
  check(r.analytic, { independentPairs: 64, cost: scale.cost, optimalEditSets: scale.count, states: scale.states });
  for (const a of groups) {
    const cases = all.slice(0, -1).filter(d => Boolean(d.path) === (a === groups[1]));
    const feasible = cases.filter(d => d.status === 'optimal');
    const spent = feasible.filter(d => d.baseline !== null && d.baseline > d.cost);
    check(a, { cases: cases.length, enumeratedSubsets: sum(cases, 'subsets'),
      optimal: feasible.length, tiedWithVerifiedAlternative: feasible.filter(d => d.count !== '1').length,
      editsCheckedBothWays: sum(cases, 'editChecks'), requiredRequestsCheckedOnPatches: sum(cases, 'required') });
    check(a.greedyOnFeasible, { optimal: feasible.filter(d => d.baseline === d.cost).length,
      moreExpensive: spent.length, stalled: feasible.filter(d => d.baseline === null).length,
      summedExcessCost: spent.reduce((total,d) => total + d.baseline - d.cost, 0) });
    assert(count(a.cases) > 0 && a.cases === count(a.optimal) + count(a.infeasible));
    check(a, { verifiedPrimaryReceipts: a.cases, primaryPatchesChecked: a.optimal });
  }
  return { syntheticAndExample: groups[0].cases, manifestPairs: groups[1].cases,
    verifiedReceipts: sum(groups, 'verifiedPrimaryReceipts') };
}

function splits(r) {
  const cases = rows(r.cases, 18);
  const summary = { pairs: cases.length };
  for (const mode of ['baseline', 'expanded']) {
    const results = cases.map(row => row[mode].result);
    assert(results.every(x => ['optimal', 'infeasible', 'budget'].includes(x.status)));
    summary[mode + 'Optimal'] = tally(results, 'status', 'optimal');
  }
  check(r.summary, summary);
  return summary;
}

const digest = /^[a-f0-9]{64}$/;

function coupled(r) {
  check(r, { format: 'shear-coupled-choices-v1' });
  assert(digest.test(r.sourceSha256) && digest.test(r.baselineSha256) && r.sourceSha256 !== r.baselineSha256);
  const runs = rows(r.cases, 13);
  const fixtures = new Map();
  const keys = new Set();
  for (const { name, variables, clauses, required, maxStates, oracle, previous, current } of runs) {
    assert(typeof name === 'string' && name.trim() && count(variables) > 0 && count(clauses) > 0);
    assert(count(required) <= clauses && count(maxStates) > 0);
    const key = name + ':' + maxStates;
    assert(!keys.has(key), 'Duplicate case and state limit');
    keys.add(key);
    count(oracle.cost);
    assert(typeof oracle.count === 'string' && /^[1-9]\d*$/.test(oracle.count) && digest.test(oracle.minimaSha256));
    const fixture = { variables, clauses, required, oracle };
    if (fixtures.has(name)) check(fixture, fixtures.get(name));
    fixtures.set(name, fixture);
    for (const solver of previous === undefined ? [current] : [previous, current]) {
      assert(['optimal', 'budget'].includes(solver.status) && count(solver.states) <= maxStates);
      if (solver.status === 'budget') assert.equal(solver.states, maxStates);
      assert(Number.isFinite(solver.elapsedMs) && solver.elapsedMs >= 0);
    }
  }
  assert.equal(fixtures.size, 12);
  const previous = runs.filter(r => r.previous).map(r => r.previous);
  assert.equal(previous.length, 9);
  return { cases: runs.length, distinctFixtures: fixtures.size, optimal: tally(runs.map(r => r.current), 'status', 'optimal'),
    budget: tally(runs.map(r => r.current), 'status', 'budget'), baselineCases: previous.length,
    baselineBudget: tally(previous, 'status', 'budget'), noBaseline: runs.length - previous.length,
    moduleHashes: [r.sourceSha256, r.baselineSha256] };
}

function proposals(r, data) {
  check(r, { schema: 1, quick: false, defaultNamespace: 'default' });
  const fixtures = new Map(data['rbac-applicability'].files.map(f => [f.file, f]));
  const files = rows(r.rows, 36, 'file');
  for (const row of files) {
    const f = fixtures.get(row.file);
    assert(f, 'Unknown proposal fixture');
    const abstention = { 'aggregation-rule': 'aggregation', 'unresolved-external-role-ref': 'externalRole' };
    check(row, { repo: f.upstream, commit: f.commitSha, sha256: f.fixtureSha256,
      hasRbac: !!(f.roles + f.roleBindings + f.clusterRoles + f.clusterRoleBindings),
      abstention: f.rawAcceptedWithDefaultNamespace ? null : abstention[f.rejectionCategory],
      bindings: f.roleBindings });
    assert.equal(row.bindings, count(row.pairs) + count(row.clusterRefs) + count(row.unresolved) + count(row.empty));
  }
  const supported = files.filter(f => f.abstention === null);
  const coverage = { files: files.length, withRbac: tally(files, 'hasRbac'), supported: supported.length,
    supportedWithRbac: tally(supported, 'hasRbac'), abstentions: files.length - supported.length,
    roleBindings: sum(files, 'bindings'), testedRolePairs: sum(files, 'pairs'),
    referencesClusterRole: sum(files, 'clusterRefs'), unresolvedRole: sum(files, 'unresolved'), emptyPairs: sum(files, 'empty') };
  check(r.coverage, coverage);
  const releases = rows(r.releases, 2, 'project');
  for (const release of releases) {
    assert(rows(release.urls, 2).every(url => /\/[a-f0-9]{40}\//.test(url)));
    assert(rows(release.sha256, 2).every(hash => digest.test(hash)));
    assert(['pass', 'fail'].includes(release.expected));
  }
  // Verify the fixture protocol separately from the observed outcomes.
  const n = supported.length;
  const pairs = coverage.testedRolePairs;
  const plan = { identity: [n, n], appended: [6 * n, 2 * n], pairs: [3 * pairs, pairs],
    releases: [releases.length, tally(releases, 'expected', 'pass')] };
  assert.deepEqual(Object.keys(r.byGroup).sort(), Object.keys(plan).sort());
  const decisions = rows(r.decisions, r.checks.checks, 'inputSha256');
  for (const d of decisions) {
    assert(digest.test(d.inputSha256) && digest.test(d.decisionSha256));
    assert(Object.hasOwn(plan, d.group) && ['pass','fail'].includes(d.expected) && ['pass','fail'].includes(d.observed));
    assert(count(d.representatives) > 0);
  }
  for (const [group, [checks, pass]] of Object.entries(plan)) {
    const records = rows(decisions.filter(d => d.group === group), checks);
    assert.equal(tally(records, 'expected', 'pass'), pass);
    check(r.byGroup[group], { matched: records.filter(d => d.expected === d.observed).length,
      maxRepresentatives: Math.max(...records.map(d => d.representatives)) });
    check(r.byGroup[group], { checks, pass, fail: checks - pass });
  }
  const groups = Object.values(r.byGroup);
  for (const g of [...groups, r.checks]) {
    assert(count(g.matched) <= g.checks && count(g.maxRepresentatives) > 0);
    const { p50, p95, max } = g.latencyMs;
    assert([p50, p95, max].every(Number.isFinite) && 0 <= p50 && p50 <= p95 && p95 <= max);
  }
  const totals = { checks: sum(groups, 'checks'), matched: sum(groups, 'matched'),
    pass: sum(groups, 'pass'), fail: sum(groups, 'fail'), maxRepresentatives: Math.max(...groups.map(g => g.maxRepresentatives)) };
  check(r.checks, totals);
  assert.equal(r.checks.latencyMs.max, Math.max(...groups.map(g => g.latencyMs.max)));
  return { ...coverage, ...totals, mismatches: totals.checks - totals.matched, releasePairs: releases.length };
}

function proposalOracle(r) {
  const stages = ['baseline', 'safe', 'missing-required', 'still-forbidden', 'extra-name', 'second-identity',
    'collateral-strict', 'collateral-relaxed', 'addition-relaxed'];
  const metrics = decisions(r, stages.length);
  const [baseline, ...changes] = r.result;
  assert.equal(baseline.allowed, 3);
  for (const [i, row] of r.result.entries()) {
    check(row, { stage: stages[i], queries: 108, scope: 'supplied-kubernetes-rbac' });
    if (i === 0) continue;
    const strict = !row.stage.endsWith('-relaxed');
    assert.equal(count(row.stillForbidden) + count(row.removedForbidden), 1);
    assert.equal(row.allowed, baseline.allowed - row.removedForbidden - count(row.lost) + count(row.added));
    assert(count(row.missingRequired) <= row.lost);
    const fail = row.missingRequired || row.stillForbidden || row.added || (strict && row.lost);
    check(row, { preserveOtherSupportedAccess: strict, status: fail ? 'fail' : 'pass' });
  }
  const expectedPass = new Set(['safe', 'collateral-relaxed']);
  return { ...metrics, proposals: changes.length, accepted: tally(changes, 'status', 'pass'),
    rejected: tally(changes, 'status', 'fail'), unexpectedVerdicts: changes.filter(x =>
      expectedPass.has(x.stage) !== (x.status === 'pass')).length,
    binaryHashes: [r.etcdSha256, r['kube-apiserverSha256']] };
}

const checks = {
  latest: firstWave,
  'enterprise-head-to-head': firstComparison,
  'v2-latest': secondWave,
  'v2-head-to-head': secondComparison,
  'protected-repair-reference': reference,
  'protected-repair-reuse': r => samples(r, 4, ['cold', 'warm']),
  'certifying-path-packing': r => samples(r, 13, ['candidate', 'baseline']),
  'rbac-applicability': applicability,
  'rbac-kubernetes-oracle': r => decisions(r, 11),
  'rbac-split-oracle': r => decisions(r, 4),
  'repair-choices': choices,
  'rule-splitting': splits
};

function assessV3(data, groups) {
  try {
    for (const k of v3) assert(data[k], 'Unavailable input ' + k);
    // Includes provenance, aggregate recomputation, runner qualification and parity consistency.
    renderEvidence(v3.map(k => data[k]));
    for (const k of v3.slice(0, 2)) {
      const { qualification: q } = data[k];
      groups[k].status = q.passed ? 'partial' : 'failed';
      groups[k].metrics = { failures: q.failures, recordedStrict: q.strict };
    }
    const calls = data[v3[1]].protocolF6SevenLayerCallGraph.f6bFortyFiveImageFunnel;
    groups[v3[1]].metrics.osvAvailable = calls.stage0RawBaseline.osvScannerAvailable;
    const p = data[v3[2]];
    groups[v3[2]].status = p.totalDiffs ? 'failed' : p.fullExactTiers === p.tiersEvaluated ? 'qualified' : 'partial';
    groups[v3[2]].metrics = { tiers: p.tiersEvaluated, executedMatches: p.executedParityTiers,
      completeMatches: p.fullExactTiers, coverage: p.dimensionCoverage };
  } catch (error) {
    for (const name of v3) {
      if (data[name]) Object.assign(groups[name], { status: 'invalid', reason: 'v3 set: ' + error.message });
    }
  }
}

export function inventory(base = root, sourceSha) {
  if (sourceSha !== undefined) assert(sha.test(sourceSha), 'Expected a full lowercase Git SHA');
  const groups = {};
  const data = {};
  for (const name of [...Object.keys(checks), ...v3, ...optional]) {
    const file = 'benchmarks/results/' + name + '.json';
    const required = !optional.includes(name);
    const group = groups[name] = { file, required, status: 'unassessed', sourceSha: null };
    try {
      const r = JSON.parse(readFileSync(new URL(file, base), 'utf8'));
      assert(r && typeof r === 'object' && !Array.isArray(r) && Object.keys(r).length, 'Expected report object');
      if (r.sourceSha !== undefined) {
        assert(sha.test(r.sourceSha), 'Invalid source SHA');
        group.sourceSha = r.sourceSha;
      }
      if (optional.includes(name)) {
        const evaluate = { 'rbac-proposal-oracle': proposalOracle, 'rbac-proposals': proposals, 'coupled-choices': coupled };
        const m = group.metrics = evaluate[name](r, data);
        const failed = m.mismatches > 0 || m.unexpectedVerdicts > 0;
        group.status = failed ? 'failed' : m.budget ? 'partial' : 'recorded';
      } else if (checks[name]) {
        const m = group.metrics = checks[name](r);
        const failure = m.mismatches > 0 || m.imagesFailed > 0 || m.mipMatches < m.mipInstances;
        group.status = failure ? 'failed' : 'recorded';
      }
      data[name] = r;
    } catch (error) {
      group.status = error.code === 'ENOENT' ? 'missing' : 'invalid';
      group.reason = error.code === 'ENOENT' ? 'No file' : error.message;
    }
  }
  assessV3(data, groups);
  const suites = groups['v2-latest'];
  const comparison = groups['v2-head-to-head'];
  if (suites.metrics && comparison.metrics) {
    try {
      check(comparison.metrics, { solved: suites.metrics.solved, crossPlane: suites.metrics.crossPlane });
    } catch (error) {
      for (const g of [suites, comparison]) Object.assign(g, { status: 'invalid', reason: error.message });
    }
  }
  const required = Object.keys(groups).filter(k => groups[k].required);
  const missingOrInvalid = Object.keys(groups).filter(k => groups[k].status === 'invalid' ||
    (groups[k].required && groups[k].status === 'missing'));
  const unversioned = required.filter(k => data[k] && !groups[k].sourceSha);
  const revisions = [...new Set(required.map(k => groups[k].sourceSha).filter(Boolean))];
  const revisionMismatch = sourceSha === undefined ? [] : required.filter(k => groups[k].sourceSha !== sourceSha);
  const unqualified = required.filter(k => groups[k].status !== 'qualified');
  const consistent = !missingOrInvalid.length && revisions.length <= 1;
  return { schema: 1, mode: 'recorded-only', consistent,
    ready: consistent && !unqualified.length && !unversioned.length && !revisionMismatch.length,
    requestedRevision: sourceSha ?? null, revisions, missingOrInvalid, unversioned, revisionMismatch,
    unqualified, groups };
}

export function run(args, base = root) {
  const { values } = parseArgs({ args, options: { strict: { type: 'boolean' }, 'source-sha': { type: 'string' } } });
  const result = inventory(base, values['source-sha']);
  const ok = result.consistent && !result.revisionMismatch.length && (!values.strict || result.ready);
  return { result, exitCode: ok ? 0 : 1 };
}

if (import.meta.main ?? (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(new URL(import.meta.url)))) {
  try {
    const { result, exitCode } = run(process.argv.slice(2));
    console.log(JSON.stringify(result, null, 2));
    process.exitCode = exitCode;
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}
