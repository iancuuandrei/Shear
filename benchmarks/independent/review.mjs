import { readFileSync, writeFileSync } from 'node:fs';
import { replay } from './recompute-archive.mjs';
import assert from 'node:assert/strict';
import { sha256 } from './score.mjs';
import { proportion, summarizeOutcomes } from '../../packages/core/src/benchmarks/metrics.js';
import { csv } from './report.mjs';
import { readEvidence, renderEvidence } from '../../scripts/check-benchmark-evidence.mjs';
import { tasksFor } from './catalog.mjs';

const percent = n => n == null ? '—' : (100 * n).toFixed(2) + '%';
const historical = [
  ['S01','128/128','Category labels and aggregate counts only'],
  ['S02','17/17 plus 2 controls','Broad edge predicate and selected denominator'],
  ['S03','6 paths, 14.3% residual','No reference inventory or plan replay'],
  ['S04','29/34','Augmented context and named exclusion'],
  ['S05','15/16','Policy labels and path objective differ'],
  ['S06','73/79 (header 81)','Rule-dependent mapping and missing eligibility records'],
  ['S07','43/43','External positives and authored controls mixed'],
  ['S08','8/9 CloudGoat','Constructed context, no independent labels'],
  ['S09','36 files (caption 35)','File inventory only'],
  ['S10','149 paths, 18.2% residual','Merged model lacks independent truth'],
  ['S11','30/30 native and WASM, 8/8 traps','Fresh native scoped regression only. Full parity unavailable','native'],
  ['S12','7 tiers','No raw repetitions or paired outputs'],
  ['S13','26/26 parser, 75/75 VEX','Truth supplied to VEX, parser accepts any overlay'],
  ['S14','12/12','Best of multiple residuals, plan receipts missing'],
  ['S15','20/20','Authored cross-plane Boolean outcomes',2],
  ['S16','100% sequential, 2,315 attempts/s','Concurrent verdicts and state equality unavailable'],
  ['S17','100 clusters, 1M effective assets','Folded simulation only'],
  ['S18','24/24','Authored pivot outcomes, external parse counts separate',3],
  ['S19','40/40','Sensitivity treating uncertain states as unverified',5],
  ['S20','24/24 L7','Authored L7 outcomes, see F7b and F7c',6],
  ['S21','4/4','Authored timelines only','root'],
  ['S22a','5.63× published, 4.03× archived','Unpaired single configuration'],
  ['S22b','2,133 published, 176.1 archived attempts/s','No completed-operation receipts'],
  ['S22c','332 KB published, 368 KB archived','Folded summary, expected-count fallback possible'],
  ['S22d','9/9 full parity','Tiers with every dimension executed and passing','parity'],
  ['S23','24/24','Authored guardrail outcomes, collector replay only',7],
  ['K8S-206','200/206 vs 184, 171, 171, 162','Different endpoints, no comparable case ledger'],
  ['K8S-scale','397.5 ms Shear vs 176.6 ms KubeLinter','Different work, no verified execution receipts'],
  ['F1','60/60 and 98% reduction','VEX input leakage and incompatible count units'],
  ['F2','12/12 vs 0/12','Comparator literals and fixture-derived heuristic'],
  ['F3a','29/30 vs 27/30 high threshold','Different diagnostic types and unchecked exits'],
  ['F3b','20/20','Suite replay only, workflow linters incomparable',2],
  ['F4a','60/60 vs 38/60','Aggregate only, distinct alert predicates and timing boundaries'],
  ['F4b','24/24','Suite replay only, no paired peer',3],
  ['F5','10.9% and 0.6% overhead','No exit validation or equivalent stages'],
  ['F6a','40/40','Suite sensitivity, no equivalent comparator',5],
  ['F6b','2,681 to 1, 99.96%','Proven result from constructed reference, population differs'],
  ['F7a','24/24 vs 12/24','Suite replay only, scanner objective differs',6],
  ['F7b','100% modeled RPS','Empty residual lists, separate endpoint from RPS','residual'],
  ['F7c','16/16 bridges','Exact expected bridge sets','bridge'],
  ['F7c-margin','16/16 margins','Finite fixture margin equality','margin'],
  ['F8','4/4','Suite attribution only, no comparative speed inference','root'],
  ['F9','24/24','Suite outcomes only, flat peer has aggregate counts',7],
  ['F9-bound','9/9','Lower bounds only','bound'],
  ['Cyclonus','243/243','Fresh regression, uncertain decisions excluded from coverage','cells'],
  ['Datadog','55/55','Broad edge smoke checks, development corpus'],
  ['k8s.io','57 files','Combined compilation only'],
  ['Cilium-Istio','11 + 29 documents','Parser counts only'],
  ...['AWS','Kubernetes','Istio','Cilium'].map(name => ['live-' + name,'Unavailable','No archived matched live decisions']),
];

export function review(scope) {
  renderEvidence(readEvidence());
  const report = replay('.');
  const cells = readFileSync('benchmarks/cyclonus-observations.json');
  const math = readFileSync('benchmarks/math-observations.json');
  const { observations } = JSON.parse(cells);
  const graphs = JSON.parse(math).rows;
  assert.equal(new Set(observations.map(row => row.id)).size, 243);
  assert.equal(observations.length, 243);
  assert.equal(new Set(graphs.map(row => row.id)).size, 16);
  assert.equal(graphs.length, 16);
  const conformance = summarizeOutcomes(observations.map(row => [
    row.label, row.status === 'DISRUPTIVE' ? 'negative'
      : ['VERIFIED','OBSERVED_SAFE'].includes(row.status) ? 'positive' : 'unverified',
  ]));
  const fixtures = readFileSync('benchmarks/fixture-observations.json');
  const nativeRows = JSON.parse(fixtures).results;
  assert.equal(nativeRows.length, 30);
  assert.equal(new Set(nativeRows.map(r => r.id)).size, nativeRows.length);
  const native = summarizeOutcomes(nativeRows.map(r => {
    assert.equal(typeof r.expected, 'boolean');
    return [r.expected ? 'positive' : 'negative', r.outcome];
  }));
  const fresh = {
    native: { sha256: sha256(fixtures), ...native },
    cyclonus: { sha256: sha256(cells), ...conformance },
    graph: { sha256: sha256(math), total: graphs.length,
      bridges: graphs.filter(row => row.status === 'completed' && Array.isArray(row.bridges)
        && JSON.stringify(row.bridges) === JSON.stringify(row.expectedBridges)).length,
      margins: graphs.filter(row => row.status === 'completed' && Number.isFinite(row.margin)
        && row.margin === row.expectedMargin).length },
  };
  const { f7b, f7c, f8, f9, parity } = report.other;
  const checks = {
    native: [native.counts.correct, native.counts.total, "results"],
    cells: [conformance.counts.correct, conformance.counts.total, 'observations'],
    root: [f8.exact, f8.total, 'suite21TemporalBisect.rows'],
    bridge: [f7c.exactBridgeSets, f7c.total, 'suite20MeshEbpfGameTheory.f7cGameTheoryResilience.details'],
    margin: [f7c.exactMargins, f7c.total, 'suite20MeshEbpfGameTheory.f7cGameTheoryResilience.details'],
    bound: [f9.marginLowerBoundsMatched, f9.marginLowerBoundsChecked, 'suite23IdpGuardrailsAndCollectors.f9IdpAndGuardrails.details'],
    residual: [f7b.fullyRemediated, f7b.total, 'suite20MeshEbpfGameTheory.f7bZeroDowntime.rows'],
    parity: [parity.fullExact, parity.tiers, 'suite22ScaleAblationParity.nativeVsWasmParity22d.rows'],
  };
  const groups = scope && tasksFor(scope).map(task => task.group);
  const rows = [];
  for (const [id, original, limit, key] of historical) {
    if (groups && !groups.some(group => id.startsWith(group))) continue;
    const view = report.byRows[key];
    const [correct, total, pointer] = view
      ? [view.counts.correct, view.counts.total, view.pointer] : checks[key] ?? [];
    const value = total ? correct / total : null;
    const comparable = total && key !== 'residual';
    const old = comparable ? original.split('/').map(part => Number.parseInt(part, 10)) : [];
    const baseline = comparable ? old[0] / old[1] : null;
    const coverage = key === 'native' ? native.metrics.coverage.value : key === 'cells' ? conformance.metrics.coverage.value : key === 'parity' ? (report.other.parity.completeTiers / total) : view ? view.metrics.coverage.value : total ? 1 : null;
    const interval = total && !['parity','residual'].includes(key) ? proportion(correct, total).interval : null;
    rows.push({
      id, original, measurement: ['native','cells'].includes(key) ? 'fresh' : ['bridge','margin'].includes(key)
        ? 'archived and fresh' : total ? 'archive replay' : 'historical only',
      corrected: total ? correct + '/' + total : null,
      status: !total ? 'unsupported or unavailable' : !comparable ? 'different endpoint'
        : value < baseline ? 'overstated' : 'survives within fixture scope',
      absoluteChangePp: comparable ? (value - baseline) * 100 : null,
      relativeChangePct: baseline ? (value / baseline - 1) * 100 : null,
      recordedDecisionCoverage: coverage, low95: interval?.[0] ?? null, high95: interval?.[1] ?? null,
      evidence: key === 'native' ? 'benchmarks/fixture-observations.json' : key === 'cells' ? 'benchmarks/cyclonus-observations.json' : pointer ? (view?.file ?? 'v3-latest.json') + '#' + pointer : null,
      freshRequired: true, limit,
    });
  }
  return { rows, fresh, sources: report.sources, observations: report.byRows, other: report.other };
}

export function filesForReview(scope) {
  const report = review(scope);
  const { rows } = report;
  const columns = Object.keys(rows[0]);
  const md = ['# Benchmark comparison against published claims', '',
    'Cyclonus and Suite 11 native are fresh regressions. F7c includes separate fresh checks. Other rows describe historical evidence. Fresh measurements are required for broader claims. The source ledger and individual decisions are in the JSON report. Reused suite rows appear again under their corresponding protocol and must never be pooled twice.',
    '', 'Coverage counts archived categorical decisions or complete parity tiers. Original execution coverage is unknown. Intervals are descriptive Wilson intervals. A dash marks an unavailable or inapplicable quantity. Differences use published claims, in percentage points and percent respectively.',
    '', '| Study | Measurement | Published or recorded | Recomputed | Change pp | Relative % | Coverage | 95% interval | Finding | Limit |',
    '|---|---|---|---|---:|---:|---:|---|---|---|',
    ...rows.map(r => ['',' ' + r.id,r.measurement,r.original,r.corrected ?? '—',r.absoluteChangePp?.toFixed(2) ?? '—',
      r.relativeChangePct?.toFixed(2) ?? '—',percent(r.recordedDecisionCoverage),
      r.low95 == null ? '—' : percent(r.low95) + '–' + percent(r.high95),r.status,r.limit,''].join(' | ').trim()),
    '', 'Fresh synthetic graph checks matched ' + report.fresh.graph.bridges + '/' + report.fresh.graph.total +
      ' bridge sets and ' + report.fresh.graph.margins + '/' + report.fresh.graph.total + ' exact margins.',
    '', 'KubeLinter recorded a shorter duration than Shear on the large fixture. The archive cannot establish equal completed work, a comparable latency advantage or an accuracy winner. The strongest evidence is agreement with selected authored references. The bridge-set errors, guardrail false positive, incomplete parity and residual exposure limit broader claims.', ''].join('\n');
  return {
    'benchmark-review.md': md, 'review.json': JSON.stringify(rows, null, 2) + '\n',
    'before-after.json': JSON.stringify(report, null, 2) + '\n',
    'before-after.csv': csv(rows, columns),
    'outstanding.csv': csv(rows.filter(r => r.freshRequired), ['id','limit','freshRequired']),
  };
}

export function updateReview(write) {
  const files = filesForReview();
  for (const path of ['docs/benchmark-review.md', 'benchmarks/review.json']) {
    const content = files[path.split('/').pop()];
    if (write) writeFileSync(path, content);
    else if (readFileSync(path, 'utf8').replaceAll('\r\n', '\n') !== content) throw new Error('Stale ' + path);
  }
}
