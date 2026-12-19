// Offline only. Keep this independent of benchmark runners, native modules and tool installs.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';

const root = new URL('../', import.meta.url);
const artifacts = ['v3-latest', 'v3-head-to-head', 'v3-wasm-parity'];
const sha = /^[a-f0-9]{40}$/;
const sum = values => values.reduce((a, b) => a + b, 0);
const rounded = (x, digits) => Number(x.toFixed(digits));
const average = (values, digits = 2) => values.length ? rounded(sum(values) / values.length, digits) : null;
const pct = (n, d) => d ? rounded(n / d * 100, 1) : null;
const unique = values => [...new Set(values)];

function fields(name, actual, expected) {
  for (const [key, value] of Object.entries(expected)) {
    assert.deepEqual(actual[key], value, name + '.' + key + ' disagrees with evidence');
  }
}

function count(n) {
  assert(Number.isSafeInteger(n) && n >= 0, 'Invalid count: ' + n);
  return n;
}

function strings(values) {
  assert(Array.isArray(values) && values.every(v => typeof v === 'string' && v.trim()), 'Invalid string list');
  assert.equal(unique(values).length, values.length, 'Duplicate identifier');
  return values;
}

function rowsOf(rows, length, key = 'id') {
  assert(Array.isArray(rows) && rows.length === length && length > 0, 'Unexpected row count for ' + key);
  strings(rows.map(r => r[key]));
  return rows;
}

// The runners compute F1 from precision and recall already rounded to one decimal.
function classification(name, report, length, truth, peer) {
  let { tp, tn, fp, fn } = report;
  if (truth) {
    tp = tn = fp = fn = 0;
    for (const row of rowsOf(report.details, length)) {
      const expected = row[truth];
      assert(typeof expected === 'boolean' && typeof row.detected === 'boolean', name + ' invalid label');
      fields(row.id, row, { pass: expected === row.detected });
      if (expected) row.detected ? tp++ : fn++;
      else row.detected ? fp++ : tn++;
    }
  }
  assert.equal(sum([tp, tn, fp, fn].map(count)), length, name + ' total');
  const precisionPct = pct(tp, tp + fp);
  const recallPct = pct(tp, tp + fn);
  const f1Pct = precisionPct === null || recallPct === null ? null :
    rounded(2 * precisionPct * recallPct / (precisionPct + recallPct || 1), 1);
  const scores = { tp, tn, fp, fn, total: length, correct: tp + tn, accuracyPct: pct(tp + tn, length),
    precisionPct, recallPct, f1Pct };
  fields(name, report, scores);
  if (peer) fields(name + ' comparison', peer, scores);
  return '| ' + name + ' | ' + scores.correct + '/' + length + ' | ' + scores.accuracyPct +
    '% | ' + fp + ' | ' + fn + ' | ' + (f1Pct === null ? '—' : f1Pct + '%') + ' |';
}

function traffic(report, peer) {
  const rows = rowsOf(report.rows, 12);
  for (const r of rows) {
    fields(r.id, r, { residualPairCount: strings(r.residualPairIds).length });
    for (const n of [r.exposureAfterPct, r.naivePreservedPct]) {
      assert(Number.isFinite(n) && n >= 0 && n <= 100, r.id + ' invalid percentage');
    }
    if (r.liveRpsPreservedPct === null) {
      // Some runs record a disrupted subset even when the whole plan is unmeasured.
      assert(r.disruptedRps === null || (Number.isFinite(r.disruptedRps) && r.disruptedRps >= 0));
    } else {
      assert(Number.isFinite(r.liveRpsTotal) && r.liveRpsTotal > 0 && Number.isFinite(r.disruptedRps)
        && r.disruptedRps >= 0, r.id + ' invalid RPS');
      fields(r.id, r, {
        liveRpsPreservedPct: rounded(Math.max(0, r.liveRpsTotal - r.disruptedRps) / r.liveRpsTotal * 100, 2)
      });
    }
  }
  const measured = rows.filter(r => r.liveRpsPreservedPct !== null);
  const shared = { measuredCount: measured.length, unmeasuredCount: rows.length - measured.length,
    fullyRemediatedCount: rows.filter(r => r.residualPairCount === 0).length,
    avgResidualExposurePct: average(rows.map(r => r.exposureAfterPct)) };
  const preserved = average(measured.map(r => r.liveRpsPreservedPct));
  const naive = average(rows.map(r => r.naivePreservedPct));
  fields('F7b', report, { ...shared, topologiesEvaluated: rows.length, avgLiveRpsPreservedPct: preserved,
    avgNaiveRpsPreservedPct: naive });
  fields('F7b comparison', peer, { ...shared, topologies: rows.length,
    kubecutZeroDowntimeRpsPreservedPct: preserved, naiveUnweightedMinCutRpsPreservedPct: naive });
}

function resilience(report) {
  const rows = rowsOf(report.details, 16);
  for (const r of rows) {
    const expected = new Set(strings(r.expectedBridges));
    const found = strings(r.foundBridges);
    fields(r.id, r, {
      domExact: expected.size === found.length && found.every(id => expected.has(id)),
      marginExact: r.actualClusterMargin !== null && count(r.actualClusterMargin) === count(r.expectedClusterMargin)
    });
  }
  const dom = rows.filter(r => r.domExact).length;
  const margin = rows.filter(r => r.marginExact).length;
  fields('F7c', report, { topologiesEvaluated: rows.length, dominatorExactMatches: dom,
    dominatorExactPct: pct(dom, rows.length), securityMarginExactMatches: margin,
    securityMarginExactPct: pct(margin, rows.length) });
}

function parity(p) {
  const dims = ['bfs', 'cut', 'cve'];
  assert.equal(p.rows.length, 9);
  let totalDiffs = 0;
  for (const [i, r] of p.rows.entries()) {
    const status = dim => r[dim + 'Parity'];
    assert(dims.every(d => ['pass', 'fail', 'skipped'].includes(status(d))), 'Invalid parity status');
    const executedDimensions = dims.filter(d => status(d) !== 'skipped');
    const skippedDimensions = dims.filter(d => status(d) === 'skipped');
    assert(executedDimensions.includes('bfs'), 'Missing BFS comparison');
    const failures = dims.filter(d => status(d) === 'fail').length;
    totalDiffs += failures;
    const exactParity = !failures && !skippedDimensions.length;
    fields('tier ' + (i + 1), r, { tier: i + 1, executedDimensions, skippedDimensions,
      checksExecuted: executedDimensions.length, checksSkipped: skippedDimensions.length,
      executedDimensionsParity: !failures, exactParity,
      parityQualification: failures ? 'DIFF' : exactParity ? 'FULL_EXACT' : 'PARTIAL_EXECUTED_EXACT' });
  }
  const fullExactTiers = p.rows.filter(r => r.exactParity).length;
  const executedParityTiers = p.rows.filter(r => r.executedDimensionsParity).length;
  const dimensionCoverage = {};
  for (const d of dims) {
    const executed = p.rows.filter(r => r.executedDimensions.includes(d)).length;
    dimensionCoverage[d] = { executed, skipped: p.rows.length - executed };
  }
  fields('parity', p, { tiersEvaluated: p.rows.length, fullExactTiers, executedParityTiers, totalDiffs,
    executedDimensions: unique(p.rows.flatMap(r => r.executedDimensions)),
    skippedDimensions: unique(p.rows.flatMap(r => r.skippedDimensions)), dimensionCoverage,
    exactParityPct: pct(fullExactTiers, p.rows.length),
    executedDimensionsParityPct: pct(executedParityTiers, p.rows.length) });
}

function funnel(report, labels) {
  const c = report.coverageDenominators;
  const rows = rowsOf(report.perWorkloadDisposition, count(c.internetExposedWorkloads), 'workloadId');
  for (const r of rows) {
    fields(r.workloadId, r, { internetExposed: true, sourceMapped: count(r.sourceFilesCount) > 0 });
    fields(r.workloadId, r, { constructedReference: r.workloadId === 'wl:prod/deployment/config-edge' });
  }
  const mapped = rows.filter(r => r.sourceMapped);
  const unmapped = rows.filter(r => !r.sourceMapped);
  const ids = list => list.map(r => r.workloadId);
  assert.equal(count(report.realImagesScanned), 45);
  assert.equal(c.constructedReferenceWorkloads, 1);
  assert.equal(rows.filter(r => r.constructedReference).length, 1, 'Expected one constructed reference');
  assert.equal(count(c.totalWorkloads), report.realImagesScanned + count(c.constructedReferenceWorkloads));
  assert.equal(c.totalWorkloads, count(c.mappedSourceWorkloads) + count(c.unmappedWorkloads));
  assert(mapped.length <= c.mappedSourceWorkloads && unmapped.length <= c.unmappedWorkloads);
  fields('F6b coverage', c, { realOciImagesScanned: report.realImagesScanned,
    internalIsolatedWorkloads: c.totalWorkloads - rows.length, exposedMappedSourceWorkloads: mapped.length,
    exposedUnmappedWorkloads: unmapped.length, exposedUnmappedWorkloadIds: ids(unmapped) });
  const allMapped = strings(c.mappedSourceWorkloadIds);
  assert.equal(allMapped.length, c.mappedSourceWorkloads);
  assert(rows.every(r => allMapped.includes(r.workloadId) === r.sourceMapped), 'Source mapping mismatch');
  const total = key => sum(rows.map(r => count(r[key])));
  for (const key of ['callGraphProven', 'uncertainDynamic', 'packageImportedOnly', 'unreachableDeadCode', 'noSourceScanned']) {
    fields('F6b states', c.stage2StateBreakdown, { [key]: total(key) });
  }
  const raw = report.stage0RawBaseline;
  const one = report.stage1ClusterPackageReachable;
  const two = report.stage2SevenLayerCallGraph;
  fields('F6b stage 1', one, { actionableAlerts: total('stage1ClusterReachableFindings') });
  fields('F6b stage 2', two, { actionableAlerts: total('callGraphProven'),
    pairedGroundTruthRecallPct: labels.recallPct, pairedGroundTruthPrecisionPct: labels.precisionPct,
    pairedGroundTruthF1Pct: labels.f1Pct, pairedGroundTruthFp: labels.fp });
  for (const stage of [one, two]) {
    const reduction = n => rounded((count(n) - stage.actionableAlerts) / Math.max(1, n) * 100, 2);
    fields('F6b reductions', stage, { reductionVsTrivyPct: reduction(raw.trivyOfflineFindings),
      reductionVsGrypePct: reduction(raw.grypeOfflineMatches) });
  }
  count(two.autoVexSuppressedCount);
  assert.equal(typeof raw.osvScannerAvailable, 'boolean');
  assert([one.relateQueryMs, two.relateQueryMs, one.endToEndGraphMs, two.endToEndMs]
    .every(n => Number.isFinite(n) && n >= 0), 'Invalid timing');
  return sum(rows.filter(r => r.constructedReference).map(r => r.callGraphProven));
}

function timelines(suite, comparison) {
  const peer = rowsOf(comparison.results, 4);
  for (const r of rowsOf(suite.rows, 4)) {
    const match = peer.find(p => p.id === r.id);
    assert(match, 'Missing F8 timeline ' + r.id);
    assert(count(r.expectedGuiltySeq) > 0 && r.expectedGuiltySeq <= count(r.commitCount));
    const exact = r.expectedGuiltySeq === r.detectedGuiltySeq;
    fields(r.id, r, { rootCauseExact: exact });
    fields(r.id, match, { exact, commitCount: r.commitCount, expectedGuiltySeq: r.expectedGuiltySeq,
      detectedGuiltySeq: r.detectedGuiltySeq });
  }
  const n = peer.filter(r => r.exact).length;
  fields('F8', suite, { timelinesEvaluated: peer.length, rootCauseAccuracyPct: pct(n, peer.length) });
  fields('F8 comparison', comparison, { timelinesEvaluated: peer.length, rootCauseExactPct: pct(n, peer.length) });
  return n;
}

function guardrails(suite, peer) {
  const report = suite.f9IdpAndGuardrails;
  const checked = report.details.filter(r => r.expectedMinMargin !== null);
  for (const r of checked) {
    fields(r.id, r, { clusterMarginUnbounded: r.clusterMargin === null,
      marginPass: r.clusterMargin !== null && count(r.clusterMargin) >= count(r.expectedMinMargin) });
  }
  const matches = checked.filter(r => r.marginPass).length;
  const totals = { totalEdgesSuppressed: sum(report.details.map(r => count(r.edgesSuppressed))),
    marginCheckType: 'lower-bound', latentGuardMarginChecked: checked.length,
    latentGuardMarginLowerBoundMatches: matches, latentGuardMarginLowerBoundPct: pct(matches, checked.length) };
  fields('F9', report, totals);
  const replay = suite.liveCollectorSixProviderReplay;
  assert.equal(replay.mode, 'replay');
  assert.equal(count(replay.accountsOk) + count(replay.accountsFailed), strings(replay.providers).length);
  assert.equal(replay.providers.length, 6);
  fields('F9 comparison', peer, { ...totals, liveCollectorProvidersOk: replay.accountsOk,
    liveCollectorProvidersFailed: replay.accountsFailed, liveCollectorDocuments: count(replay.totalDocuments) });
}

function qualification(q, conditions) {
  assert.equal(typeof q.strict, 'boolean');
  const failed = conditions.filter(([ok]) => !ok).map(([, label]) => label);
  const reasons = strings(q.failures);
  assert.equal(reasons.length, failed.length, 'Mismatch in recorded qualification failures');
  failed.forEach((label, i) => assert(reasons[i].includes(label), 'Missing qualification failure ' + label));
  fields('qualification', q, { passed: failed.length === 0 });
  return failed;
}

export function readEvidence(base = root) {
  return artifacts.map(name => JSON.parse(readFileSync(new URL('benchmarks/results/' + name + '.json', base), 'utf8')));
}

export function renderEvidence(reports, { strict = false, sourceSha } = {}) {
  const [s, h, standalone] = reports;
  assert.equal(reports.length, 3);
  assert(sha.test(s.sourceSha), 'Expected a full source SHA');
  if (sourceSha !== undefined) assert.equal(s.sourceSha, sourceSha, 'Unexpected source SHA');
  assert(/^\d+\.\d+\.\d+$/.test(s.engineVersion), 'Invalid engine version');
  for (const report of reports) {
    assert.equal(new Date(report.generatedAt).toISOString(), report.generatedAt);
    const identity = { sourceSha: s.sourceSha, engineVersion: s.engineVersion, generatedAt: report.generatedAt };
    fields('report', report, identity);
    fields('provenance', report.provenance, identity);
  }
  const p = s.suite22ScaleAblationParity.nativeVsWasmParity22d;
  parity(p);
  fields('suite provenance', s.provenance, { executedDimensions: p.executedDimensions,
    skippedDimensions: p.skippedDimensions });
  assert.deepEqual(standalone, { generatedAt: s.generatedAt, sourceSha: s.sourceSha, engineVersion: s.engineVersion,
    provenance: s.provenance, runtime: s.runtime, ...p }, 'Standalone parity disagrees with suite');

  const ia = h.protocolF4MultiCloudIac.f4aDomainLocalIac;
  const cloud = s.suite18MultiCloud.crossCloudF4b;
  const labels = s.suite19CallGraph.f6aFortyCaseMatrix;
  const calls = h.protocolF6SevenLayerCallGraph;
  const mesh = s.suite20MeshEbpfGameTheory;
  const comparison = h.protocolF7MeshEbpfZeroDowntime;
  const b = mesh.f7bZeroDowntime;
  const c = mesh.f7cGameTheoryResilience;
  const identity = s.suite23IdpGuardrailsAndCollectors;
  const f9 = identity.f9IdpAndGuardrails;
  const replay = identity.liveCollectorSixProviderReplay;
  const scores = [
    classification('F4a (aggregate only)', ia.kubecutV3, 60),
    classification('F4b', cloud, 24, 'expectedReachable', h.protocolF4MultiCloudIac.f4bCrossCloudPivots.kubecutV3),
    classification('F6a', labels, 40, 'expectedReachable', calls.f6aFortyCaseGroundTruth),
    classification('F7a', mesh.f7aMeshL7, 24, 'expected', comparison.f7aMeshL7.kubecutV3),
    classification('F9', f9, 24, 'expectedReachable', h.protocolF9IdpGuardrailsAndLiveCollectors.kubecutV31)
  ];
  traffic(b, comparison.f7bZeroDowntimeRps);
  resilience(c);
  guardrails(identity, h.protocolF9IdpGuardrailsAndLiveCollectors.kubecutV31);
  const hits = timelines(s.suite21TemporalBisect, h.protocolF8TemporalBisect.kubecutV3);
  const f = calls.f6bFortyFiveImageFunnel;
  const constructed = funnel(f, labels);
  const d = f.coverageDenominators;
  const raw = f.stage0RawBaseline;
  const one = f.stage1ClusterPackageReachable;
  const two = f.stage2SevenLayerCallGraph;
  const common = [
    [b.measuredCount === b.topologiesEvaluated && b.avgLiveRpsPreservedPct === 100, 'F7b zero-downtime'],
    [b.fullyRemediatedCount === b.topologiesEvaluated, 'F7b zero-residual']
  ];
  const end = [[f9.accuracyPct === 100, 'F9 accuracy'], [replay.accountsFailed === 0, 'collector']];
  const suiteFailures = qualification(s.qualification, [
    [cloud.accuracyPct === 100, 'F4b'], [cloud.tierZeroLawPass === true, 'TierZero'],
    [labels.accuracyPct === 100, 'F6a'], [labels.hasCartesianProduct === false, 'CartesianProduct'],
    [mesh.f7aMeshL7.accuracyPct === 100, 'F7a'], ...common,
    [c.dominatorExactPct === 100, 'F7c dominator'], [c.securityMarginExactPct === 100, 'F7c Security Margin'],
    [hits === 4, 'F8'], [p.totalDiffs === 0, 'parity'], ...end,
    [identity.continuousDriftWatchReplay.bisectExact === true, 'drift watch']
  ]);
  const comparisonFailures = qualification(h.qualification, [
    [ia.kubecutV3.accuracyPct === 100, 'F4a'], [ia.trivyConfigOffline.available === true, 'F4a Trivy'],
    [cloud.accuracyPct === 100, 'F4b'], [labels.accuracyPct === 100, 'F6a'],
    [mesh.f7aMeshL7.accuracyPct === 100, 'F7a'], [comparison.f7aMeshL7.trivyK8sOffline.available === true, 'F7a Trivy'],
    ...common, [hits === 4, 'F8'], ...end
  ]);
  const failures = unique([...suiteFailures, ...comparisonFailures]);
  if (strict) {
    if (p.fullExactTiers !== p.tiersEvaluated) failures.push('Incomplete parity');
    if (b.rows.some(row => row.availabilityStatus !== 'VERIFIED')) failures.push('Missing availability evidence');
    if (labels.details.some(row => row.detectedState !== 'CALL_GRAPH_PROVEN')) failures.push('Unverified call graph');
  }
  if (strict && failures.length) throw new Error('Qualification failed: ' + failures.join(', '));

  const sources = reports.map((r, i) => {
    const name = artifacts[i] + '.json';
    const digest = createHash('sha256').update(JSON.stringify(r)).digest('hex');
    return '| [' + name + '](../benchmarks/results/' + name + ') | ' + r.generatedAt + ' | `' + digest + '` |';
  });
  const result = list => list.length ? 'Failed (' + list.join(', ') + ')' : 'Passed';
  return `<!-- Generated by scripts/check-benchmark-evidence.mjs --write -->
# Recorded v3 benchmark evidence

**${failures.length ? 'Qualification failed' : 'Qualification passed'}** for engine ${s.engineVersion} at \`${s.sourceSha}\`. These results describe the recorded revision only.

| Run | Runner qualification | Strict mode during recording |
| --- | --- | --- |
| Suites | ${result(suiteFailures)} | ${s.qualification.strict} |
| Head-to-head | ${result(comparisonFailures)} | ${h.qualification.strict} |

## Historical Boolean outcomes

These are legacy arithmetic checks. The [corrected review](benchmark-review.md) accounts for uncertain decisions and missing observations.

| Protocol | Correct | Accuracy | False positives | False negatives | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
${scores.join('\n')}

F9 met ${f9.latentGuardMarginLowerBoundMatches}/${f9.latentGuardMarginChecked} margin lower bounds and suppressed ${f9.totalEdgesSuppressed} edges. Collector replay recorded ${replay.accountsOk}/${replay.providers.length} successful accounts and ${replay.totalDocuments} documents.

## F6b constructed topology

The topology combines ${f.realImagesScanned} image workloads with one constructed reference workload (config-edge). Source was mapped for ${d.mappedSourceWorkloads}/${d.totalWorkloads} workloads, including ${d.exposedMappedSourceWorkloads}/${d.internetExposedWorkloads} exposed workloads.

| Stage | Recorded count | Query (ms) | Stage elapsed (ms) |
| --- | ---: | ---: | ---: |
| Cluster | ${one.actionableAlerts} | ${one.relateQueryMs} | ${one.endToEndGraphMs} |
| Call graph | ${two.actionableAlerts} | ${two.relateQueryMs} | ${two.endToEndMs} |

The constructed reference accounted for **${constructed}/${two.actionableAlerts}** call graph findings. Automatic VEX suppressions totaled ${two.autoVexSuppressedCount}. The baseline recorded ${raw.trivyOfflineFindings} Trivy findings and ${raw.grypeOfflineMatches} Grype matches. OSV-Scanner was ${raw.osvScannerAvailable ? 'available' : 'unavailable'}. These counts use different units. F6a measures accuracy separately.

## Traffic, resilience and history

- F7b measured ${b.measuredCount}/${b.topologiesEvaluated} topologies. Mean traffic preserved was ${b.avgLiveRpsPreservedPct === null ? 'unmeasured' : b.avgLiveRpsPreservedPct + '%'}. **${b.fullyRemediatedCount}/${b.topologiesEvaluated}** had zero residual pairs. Mean residual exposure was **${b.avgResidualExposurePct}%**.
- F7c matched ${c.dominatorExactMatches}/${c.topologiesEvaluated} expected dominator sets and ${c.securityMarginExactMatches}/${c.topologiesEvaluated} exact security margins.
- F8 identified the expected revision on ${hits}/${s.suite21TemporalBisect.timelinesEvaluated} timelines.

## Native and WASM comparisons

${p.executedParityTiers}/${p.tiersEvaluated} tiers matched on all executed dimensions. **${p.fullExactTiers}/${p.tiersEvaluated}** tiers passed every dimension. Skipped checks do not count as passes.

| Dimension | Executed | Skipped |
| --- | ---: | ---: |
${Object.entries(p.dimensionCoverage).map(([name, v]) => '| ' + name + ' | ' + v.executed + ' | ' + v.skipped + ' |').join('\n')}

## Inputs

| Report | Recorded (UTC) | SHA-256 of compact JSON |
| --- | --- | --- |
${sources.join('\n')}

See [methodology and limitations](benchmarks.md).
`;
}

export function main(args, base = root) {
  const { values } = parseArgs({ args, options: {
    check: { type: 'boolean' }, write: { type: 'boolean' }, strict: { type: 'boolean' },
    'source-sha': { type: 'string' }, 'require-head': { type: 'boolean' }
  } });
  assert(!(values.check && values.write), 'Choose --check or --write');
  const reports = readEvidence(base);
  assert(!(values['require-head'] && values['source-sha']), 'Choose either --require-head or --source-sha');
  const sourceSha = values['require-head']
    ? execFileSync('git', ['rev-parse', 'HEAD'], { cwd: base, encoding: 'utf8' }).trim()
    : values['source-sha'];
  const output = renderEvidence(reports, { strict: values.strict, sourceSha });
  const file = new URL('docs/benchmark-evidence.md', base);
  if (values.write) writeFileSync(file, output);
  else if (readFileSync(file, 'utf8').replace(/\r\n/g, '\n') !== output) {
    throw new Error('Stale docs/benchmark-evidence.md. Review inputs and run node scripts/check-benchmark-evidence.mjs --write');
  }
  return (values.write ? 'Updated' : 'Checked') + ' v3 evidence at ' + reports[0].sourceSha +
    '. Qualification ' + (reports.slice(0, 2).every(r => r.qualification.passed) ? 'passed' : 'FAILED') + '.';
}

// Node 20 lacks import.meta.main. Resolve both sides for Windows junctions.
if (import.meta.main ?? (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(new URL(import.meta.url)))) {
  try {
    console.log(main(process.argv.slice(2)));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
