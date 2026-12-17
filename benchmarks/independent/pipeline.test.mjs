import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, outcome } from './pipeline.mjs';
import { sha256 } from './score.mjs';
import { filesForReview } from './review.mjs';
import { tasksFor, benchmarkScopes } from './catalog.mjs';

const completed = { status: 'completed', exitCode: 0, complete: true };
const tagged = value => sha256(JSON.stringify(value));

function sample() {
  const cases = ['red', 'green', 'blue'].map((color, i) => ({
    caseId: String(i), inputSha256: tagged(color), label: color === 'red' ? 'positive' : 'negative',
  }));
  const plannedRuns = ['camera','reader'].map(tool => ({
    tool, version: 'v1', adapterSha256: tagged(tool), configurationSha256: tagged([tool]),
  }));
  const task = { id: 'F1.classification', unit: 'card', preparation: 'unchanged',
    decisionRule: 'red', protocolRevision: '1', executionPolicySha256: tagged('single pass') };
  const manifest = { schemaVersion: 1, plannedRuns, task, datasets: [{
    id: 'cards', origin: 'internal', inference: 'descriptive', cases,
    provenance: { source: 'color cards', revision: '1', labelSource: 'print specification',
      selection: 'all', snapshotSha256: tagged(cases) },
  }] };
  const runs = plannedRuns.map(plan => ({ ...plan, task: structuredClone(task),
    observations: cases.map(({ caseId, inputSha256 }) => ({
      ...completed, caseId, inputSha256, outcome: 'negative',
    })) }));
  return { manifest, runs };
}

function execute({ manifest, runs }) {
  const manifestSha256 = tagged(manifest);
  const receipts = { schemaVersion: 1, manifestSha256, runs: runs.map(run => ({
    ...run, manifestSha256, rawOutputSha256: tagged(run.observations),
  })) };
  const files = evaluate('enterprise-v2', JSON.stringify(manifest), JSON.stringify(receipts));
  return JSON.parse(files['report.json']);
}

test('wrong observations remain wrong after relabeling case identifiers and permuting the join', () => {
  const input = sample();
  const baseline = execute(input);
  assert.equal(baseline.results[0].byDataset[0].counts.fn, 1);
  for (const rows of [input.manifest.datasets[0].cases, ...input.runs.map(r => r.observations)]) {
    for (const row of rows) row.caseId = 'card-' + row.caseId;
  }
  input.runs[1].observations.reverse();
  assert.deepEqual(execute(input).results[0].byDataset, baseline.results[0].byDataset);
});

for (const [name, change] of [
  ['objective', r => { r.task.decisionRule = 'blue'; }],
  ['preparation', r => { r.task.preparation = 'edited'; }],
  ['missing case', r => r.observations.pop()],
  ['asymmetric bytes', r => { r.observations[0].inputSha256 = tagged('purple'); }],
  ['duplicate case', r => r.observations.push(r.observations[0])],
]) test('rejects ' + name, () => {
  const input = sample();
  change(input.runs[1]);
  assert.throws(() => execute(input));
});

test('unknown, unverified and unsuccessful executions remain separate', () => {
  const input = sample();
  const rows = input.runs[0].observations;
  rows[0].state = 'UNKNOWN';
  rows[1].state = 'UNVERIFIED';
  rows[2].complete = false;
  const { counts } = execute(input).results[0].byDataset[0];
  assert.deepEqual([counts.correct, counts.covered, counts.unknown, counts.unverified, counts.error], [0,0,1,1,1]);
  assert.equal(outcome({ ...completed, status: 'timeout', outcome: 'positive' }, 'classification'), 'timeout');
  assert.equal(outcome({ ...completed, exitCode: 1, outcome: 'positive' }, 'classification'), 'error');
});

test('parity needs every dimension and the entire result', () => {
  const data = { bfs: [1], cut: [2], cve: [3] };
  const row = { ...completed, executed: { bfs: true, cut: true, cve: true }, native: data, wasm: structuredClone(data) };
  assert.equal(outcome(row, 'parity'), 'pass');
  row.wasm.cut.push(4);
  assert.equal(outcome(row, 'parity'), 'fail');
  delete row.executed.cve;
  assert.equal(outcome(row, 'parity'), 'unverified');
});

test('remediation requires evidence of the applied change and preserved dependencies', () => {
  const row = { ...completed, residualPairs: [], appliedChanges: ['color'], dependencies: [{ preserved: true }],
    replaySha256: tagged('replay'), appliedPlanSha256: tagged('plan'), availabilityStatus: 'VERIFIED' };
  assert.equal(outcome(row, 'remediation'), 'pass');
  assert.equal(outcome({ ...row, residualPairs: ['remaining'] }, 'remediation'), 'fail');
  assert.equal(outcome({ ...row, availabilityStatus: 'UNVERIFIED' }, 'remediation'), 'unverified');
  assert.equal(outcome({ ...row, dependencies: [] }, 'remediation'), 'unverified');
});

test('archive lists every scope and finite differences', () => {
  for (const scope of benchmarkScopes) {
    const rows = JSON.parse(filesForReview(scope)['review.json']);
    for (const { group } of tasksFor(scope)) assert(rows.some(row => row.id.startsWith(group)));
    for (const row of rows.filter(r => r.corrected && r.id !== 'F7b')) assert(Number.isFinite(row.absoluteChangePp));
  }
});
