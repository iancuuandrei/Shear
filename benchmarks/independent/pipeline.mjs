import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual, parseArgs } from 'node:util';
import { score, sha256 } from './score.mjs';
import { csv, reportFiles, writeReports } from './report.mjs';
import { tasksFor } from './catalog.mjs';
import { filesForReview, updateReview } from './review.mjs';

const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const present = value => value !== null && value !== undefined && value !== '';
const finite = value => Number.isFinite(value) && value >= 0;

export function outcome(row, type, reference) {
  if (['timeout','error','unknown','unverified','abstention'].includes(row.status)) return row.status;
  if (row.status !== 'completed' || row.exitCode !== 0 || row.complete !== true) return 'error';
  if (type === 'classification') {
    if (['UNKNOWN','UNVERIFIED','UNCERTAIN_DYNAMIC'].includes(row.state)) {
      return row.state === 'UNKNOWN' ? 'unknown' : 'unverified';
    }
    return ['positive','negative'].includes(row.outcome) ? row.outcome : 'unverified';
  }
  if (type === 'remediation') {
    if (!Array.isArray(row.residualPairs) || !Array.isArray(row.appliedChanges) ||
        !row.appliedChanges.length || !digest(row.replaySha256) || !digest(row.appliedPlanSha256) ||
        !Array.isArray(row.dependencies) || !row.dependencies.length ||
        row.dependencies.some(d => typeof d.preserved !== 'boolean') ||
        !['VERIFIED','DISRUPTIVE'].includes(row.availabilityStatus)) return 'unverified';
    return row.availabilityStatus === 'VERIFIED' && row.dependencies.every(d => d.preserved)
      && row.residualPairs.length === 0 ? 'pass' : 'fail';
  }
  if (type === 'parity') {
    const dims = ['bfs','cut','cve'];
    if (dims.some(d => !Array.isArray(row.native?.[d]) || !Array.isArray(row.wasm?.[d])
      || row.executed?.[d] !== true)) return 'unverified';
    return dims.every(d => isDeepStrictEqual(row.native[d], row.wasm[d])) ? 'pass' : 'fail';
  }
  if (type === 'exact') {
    if (!present(reference) || !present(row.actual)) return 'unverified';
    return isDeepStrictEqual(reference, row.actual) ? 'pass' : 'fail';
  }
  if (type === 'timing') return finite(row.elapsedMs) && row.elapsedMs > 0 ? 'measured' : 'error';
  return finite(row.value) ? 'measured' : 'error';
}

export function evaluate(scope, manifestBytes, receiptsBytes) {
  const manifest = JSON.parse(manifestBytes);
  const receipts = JSON.parse(receiptsBytes);
  const binding = sha256(manifestBytes);
  const task = tasksFor(scope).find(t => t.id === manifest.task?.id);
  assert(task, 'Unregistered task for this command');
  assert.equal(receipts.manifestSha256, binding, 'Wrong manifest');
  assert(manifest.task.unit && manifest.task.decisionRule && manifest.task.preparation &&
    digest(manifest.task.executionPolicySha256), 'Missing protocol');
  const cases = new Map();
  for (const dataset of manifest.datasets) {
    assert(dataset.cases.length && dataset.provenance?.source && digest(dataset.provenance.snapshotSha256));
    for (const item of dataset.cases) {
      assert(item.caseId && digest(item.inputSha256) && !cases.has(item.caseId), 'Invalid or duplicate case');
      cases.set(item.caseId, item);
    }
  }
  assert(cases.size && receipts.runs.length === manifest.plannedRuns.length && receipts.runs.length);
  if (scope.startsWith('enterprise')) assert(receipts.runs.length >= 2, 'No comparable peer');
  const seen = new Set();
  const observations = [];
  const summaries = [];
  for (const run of receipts.runs) {
    const plan = manifest.plannedRuns.find(p => p.tool === run.tool);
    assert(plan && !seen.has(run.tool), 'Unplanned or duplicate run');
    seen.add(run.tool);
    assert.equal(run.manifestSha256, binding);
    assert.deepEqual(run.task, manifest.task, 'Asymmetric objective or preparation');
    for (const key of ['version','configurationSha256','adapterSha256']) {
      assert(plan[key] && plan[key] === run[key], 'Changed tool configuration');
    }
    assert.equal(sha256(JSON.stringify(run.observations)), run.rawOutputSha256, 'Observation digest mismatch');
    const pending = new Set(cases.keys());
    const rows = run.observations.map(row => {
      assert(pending.delete(row.caseId), 'Duplicate or unexpected observation');
      const item = cases.get(row.caseId);
      assert.equal(row.inputSha256, item.inputSha256, 'Asymmetric input');
      const result = outcome(row, task.type, item.reference);
      observations.push({ tool: run.tool, caseId: row.caseId, result, raw: row });
      return { caseId: row.caseId, inputSha256: row.inputSha256, outcome: result };
    });
    assert.equal(pending.size, 0, 'Missing observations');
    run.predictions = rows;
    const valid = rows.filter(r => ['pass','fail','measured','positive','negative'].includes(r.outcome));
    const passed = rows.filter(r => r.outcome === 'pass').length;
    const summary = { tool: run.tool, total: rows.length, observed: valid.length,
      coverage: valid.length / rows.length, complete: valid.length === rows.length };
    if (['parity','remediation','exact'].includes(task.type)) {
      Object.assign(summary, { passed, qualified: passed === rows.length });
    }
    if (task.type === 'timing' && summary.complete) {
      const samples = run.observations.map(r => r.elapsedMs).sort((a,b) => a-b);
      const mid = Math.floor(samples.length / 2);
      summary.medianMs = (samples[mid] + samples[Math.floor((samples.length-1)/2)]) / 2;
    }
    summaries.push(summary);
  }
  const normalized = JSON.stringify(receipts);
  const files = task.type === 'classification' ? reportFiles(score(manifestBytes, normalized)) : {};
  const evidence = { scope, task, manifestSha256: binding, receiptsSha256: sha256(receiptsBytes),
    summaries, observations, pendingTasks: tasksFor(scope).filter(t => t.id !== task.id) };
  return {
    ...files, 'manifest.json': manifestBytes, 'receipts.json': receiptsBytes,
    'normalized.json': normalized, 'evaluation.json': JSON.stringify(evidence, null, 2),
    'execution.csv': csv(observations, ['tool','caseId','result']),
    'summary.csv': csv(summaries, ['tool','total','observed','coverage','complete','passed','qualified','medianMs']),
  };
}

export async function run(scope) {
  const { values } = parseArgs({ options: {
    replay: { type: 'boolean' }, measure: { type: 'boolean' }, out: { type: 'string' }, manifest: { type: 'string' }, receipts: { type: 'string' },
    check: { type: 'boolean' }, write: { type: 'boolean' }, strict: { type: 'boolean' },
  } });
  if (scope && !values.replay && !values.manifest && !values.receipts) {
    if (scope === 'enterprise-v3') {
      const { historyPairs } = await import('./history-pairs.mjs');
      return historyPairs(values.out ?? 'benchmarks-F8-' + Date.now());
    }
    if (scope.startsWith('enterprise')) {
      throw new Error('Comparative run requires matched --manifest and --receipts. No historical fallback.');
    }
    const { collect } = await import('./collect.mjs');
    return collect(scope, values.out ?? 'benchmarks-' + scope + '-' + Date.now());
  }
  if (values.replay && (values.measure || values.manifest || values.receipts)) {
    throw new Error('Archive replay and measurement are mutually exclusive');
  }
  if (values.check || values.write) {
    assert(!scope && !(values.check && values.write) && !values.manifest && !values.receipts);
    return updateReview(values.write);
  }
  if (values.manifest || values.receipts) {
    assert(scope && values.manifest && values.receipts && values.out);
    const files = evaluate(scope, readFileSync(values.manifest), readFileSync(values.receipts));
    writeReports(values.out, files);
    const { summaries } = JSON.parse(files['evaluation.json']);
    console.table(summaries);
    if (summaries.some(s => !s.complete || s.qualified === false)) process.exitCode = 1;
    return;
  }
  const files = filesForReview(scope);
  if (values.out) writeReports(values.out, files);
  console.log(files['benchmark-review.md']);
  if (values.strict) throw new Error('Archive replay cannot qualify a fresh run');
}
