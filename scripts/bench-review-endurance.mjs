// Differential checks for two-slot review sessions. All inputs are synthetic and local.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { compareRbacChangeFromStrings as compare, createRbacReviewSession as createSession,
  reviewRbacRepairFromStrings as review } from '@shear/core';

const { values: { quick, write } } = parseArgs({ options: {
  quick: { type: 'boolean', default: false }, write: { type: 'boolean', default: false }
} });
assert(!(quick && write), 'Smoke runs cannot replace the full record');
assert(quick || global.gc, 'Full runs require node --expose-gc');

const subject = { kind: 'User', name: 'pat' };
const request = (resource, verb) => ({ subject, namespace: 'lab', apiGroup: '', resource, verb, name: 'demo' });
const read = request('pods', 'get');
const other = request('configmaps', 'update');
const forbid = request('pods', 'update');
const contract = (fields = {}) => JSON.stringify({
  version: 1, scope: 'supplied-kubernetes-rbac', required: [read], forbidden: [forbid], ...fields
});
const rule = (resources, verbs) => ({ apiGroups: [''], resources, verbs, resourceNames: ['demo'] });
const policy = rules => {
  const apiVersion = 'rbac.authorization.k8s.io/v1';
  const metadata = { name: 'editor', namespace: 'lab' };
  return [{ apiVersion, kind: 'Role', metadata, rules }, { apiVersion, kind: 'RoleBinding', metadata,
    roleRef: { apiGroup: 'rbac.authorization.k8s.io', kind: 'Role', name: 'editor' },
    subjects: [subject] }].map(x => JSON.stringify(x)).join('\n---\n');
};
const source = policy([rule(['pods', 'configmaps'], ['get', 'update'])]);
const trimmed = policy([rule(['pods', 'configmaps'], ['get'])]);
const exact = policy([rule(['pods'], ['get']), rule(['configmaps'], ['get', 'update'])]);
const simple = contract();
const expensive = contract({ editCosts: { 'remove-rule-verb': 7 } });
const constrained = contract({ required: [read, other] });
const split = contract({ required: [read, other], editCosts: { 'remove-rule-cell': 3 } });
const strict = contract({ preserveOtherSupportedAccess: true });

const changedSource = source.replace('"pat"', '"sam"');
const changedCandidate = trimmed.replace('"pat"', '"sam"');
assert.equal(source.length, changedSource.length);
assert.equal(trimmed.length, changedCandidate.length);

const started = performance.now();
const outcomes = { optimal: 0, infeasible: 0, budget: 0, pass: 0, fail: 0, limitErrors: 0 };
const totals = { reviews: 0, comparisons: 0, mutationProbes: 0, statelessMs: 0, sessionMs: 0 };
const mix = createHash('sha256');
const empty = { hits: 0, misses: 0, entries: 0, retainedChars: 0 };
const limit = 1024;
const session = createSession({ maxRetainedChars: limit });
const witness = createSession({ maxRetainedChars: limit });

function bounded(s, cap) {
  const stats = s.stats();
  for (const n of Object.values(stats)) assert(Number.isSafeInteger(n) && n >= 0);
  assert(stats.entries <= 2 && stats.retainedChars <= stats.entries * cap);
  return stats;
}

function clear(s) {
  s.clear();
  assert.deepEqual(s.stats(), empty);
}

// No serialization of results. Preserve arrays, types, undefined fields and all proof content.
function omitElapsed(value) {
  if (value && typeof value === 'object') {
    for (const k of Object.keys(value)) {
      if (k === 'elapsedMs') delete value[k];
      else omitElapsed(value[k]);
    }
  }
  return value;
}

function differential(s, cap, method, args, expected) {
  const reference = method === 'review' ? review : compare;
  mix.update(JSON.stringify([method, args]) + '\n');
  totals[method === 'review' ? 'reviews' : 'comparisons']++;
  const start = performance.now();
  const baseline = reference(...args);
  const mid = performance.now();
  const actual = s[method](...args);
  totals.statelessMs += mid - start;
  totals.sessionMs += performance.now() - mid;
  bounded(s, cap);
  assert.deepEqual(omitElapsed(actual), omitElapsed(baseline));
  const status = method === 'review' ? actual.choices.status : actual.status;
  assert.equal(status, expected);
  outcomes[status]++;
  return actual;
}

function reviewCase(text, spec, expected, options = {}) {
  return differential(session, limit, 'review', [text, spec, options], expected);
}

function comparison(spec, candidate, expected, s = session, cap = limit, text = source) {
  return differential(s, cap, 'compare', [text, spec, candidate], expected);
}

function errorCase() {
  const args = [source, simple, trimmed, { maxRepresentatives: 1 }];
  mix.update(JSON.stringify(['compare-limit', args]) + '\n');
  const capture = fn => {
    try { fn(...args); } catch (error) {
      assert.match(error.message, /limit/i);
      return [error.name, error.message];
    }
    assert.fail('Expected representative limit rejection');
  };
  assert.deepEqual(capture(compare), capture(session.compare.bind(session)));
  bounded(session, limit);
  outcomes.limitErrors++;
}

// Exercise exact boundaries and source replacement before measuring the long-lived session.
for (const cap of [0, source.length - 1, source.length, exact.length]) {
  const s = createSession({ maxRetainedChars: cap });
  comparison(simple, trimmed, 'pass', s, cap);
  const retained = cap >= source.length;
  assert.deepEqual(s.stats(), { hits: 0, misses: 2, entries: retained ? 2 : 0,
    retainedChars: retained ? source.length + trimmed.length : 0 });
  comparison(strict, exact, 'pass', s, cap);
  const both = cap >= exact.length;
  assert.deepEqual(s.stats(), { hits: Number(retained), misses: retained ? 3 : 4, entries: Number(retained) + Number(both),
    retainedChars: (retained ? source.length : 0) + (both ? exact.length : 0) });
  clear(s);
}

comparison(simple, trimmed, 'pass');
assert.deepEqual(witness.stats(), empty);
comparison(strict, trimmed, 'fail');
assert.deepEqual(session.stats(), { hits: 2, misses: 2, entries: 2, retainedChars: source.length + trimmed.length });
comparison(simple, changedCandidate, 'fail');
assert.equal(session.stats().misses, 3);
comparison(simple, changedCandidate, 'fail', session, limit, changedSource);
assert.equal(session.stats().misses, 5);
comparison(simple, trimmed, 'pass', witness);
const independent = witness.stats();
clear(session);
assert.deepEqual(witness.stats(), independent);
// Identical manifest bytes resolve to different resources under a namespace change.
const implicit = text => text.replaceAll(',"namespace":"lab"', '');
for (const defaultNamespace of ['lab', 'dev', 'lab']) {
  comparison(contract({ defaultNamespace }), implicit(trimmed), defaultNamespace === 'lab' ? 'pass' : 'fail',
    session, limit, implicit(source));
}
assert.equal(session.stats().misses, 6);
clear(session);
const detached = witness.stats();
detached.entries = 999;
assert.deepEqual(witness.stats(), independent);

function cycle(index) {
  const report = reviewCase(source, simple, 'optimal');
  assert.equal(report.choices.cost, 1);
  report.catalog[0].breaks[0].request.subject.name = 'mutated';
  report.bundle.patchedSource = 'mutated';
  report.choices.cost = 999;
  reviewCase(source, simple, 'optimal');
  totals.mutationProbes++;
  assert.equal(reviewCase(source, expensive, 'optimal').choices.cost, 7);
  reviewCase(source, constrained, 'infeasible');
  assert.equal(reviewCase(source, split, 'optimal').choices.cost, 3);
  reviewCase(source, simple, 'budget', { maxStates: 1 });
  reviewCase(source, simple, 'optimal', { maxStates: 1000, timeBudgetMs: 5000 });

  const proposal = comparison(simple, trimmed, 'pass');
  proposal.decisions[0].request.subject.name = 'mutated';
  proposal.lost.length = 0;
  proposal.status = 'fail';
  comparison(simple, trimmed, 'pass');
  totals.mutationProbes++;
  comparison(strict, trimmed, 'fail');
  errorCase();
  comparison(simple, trimmed, 'pass');
  comparison(simple, changedCandidate, 'fail');
  comparison(strict, exact, 'pass');
  comparison(simple, source, 'fail');
  reviewCase(changedSource, simple, 'infeasible');

  // Never reuse this text in a later cycle. Both slots must churn, not grow.
  const tail = '\n# revision ' + String(index).padStart(6, '0') + '\n';
  comparison(simple, trimmed + tail, 'pass', session, limit, source + tail);
  comparison(strict, trimmed + tail, 'fail', session, limit, source + tail);
  assert.equal(session.stats().retainedChars, source.length + trimmed.length + 2 * tail.length);
}

const batchCount = quick ? 2 : 10;
const cyclesPerBatch = quick ? 1 : 18;
function snapshot() {
  global.gc?.();
  const { heapUsed, rss } = process.memoryUsage();
  return { heapUsed, rss, ...bounded(session, limit) };
}

const before = snapshot();
const batches = [];
for (let batch = 0; batch < batchCount; batch++) {
  for (let i = 0; i < cyclesPerBatch; i++) cycle(batch * cyclesPerBatch + i);
  assert.deepEqual(witness.stats(), independent);
  batches.push(snapshot());
}
const last = batches.at(-1);
assert(last.entries === 2 && last.hits > 0 && last.misses > 0);
clear(session);
comparison(simple, trimmed, 'pass', witness);
assert.deepEqual(session.stats(), empty);
assert.equal(witness.stats().hits, independent.hits + 2);
clear(witness);
const afterClear = snapshot();
const round = value => Number(value.toFixed(2));
const record = {
  schema: 1, quick, scope: 'Synthetic RBAC differential checks in a single process',
  runtime: { node: process.version, platform: process.platform, arch: process.arch, explicitGc: !!global.gc },
  batchCount, cyclesPerBatch, inputSequenceSha256: mix.digest('hex'), maxRetainedCharsPerSlot: limit,
  ...totals, statelessMs: round(totals.statelessMs), sessionMs: round(totals.sessionMs), outcomes,
  memoryBytes: { before, batches, afterClear }, elapsedMs: round(performance.now() - started)
};
const json = JSON.stringify(record, null, 2) + '\n';
if (write) writeFileSync(new URL('../benchmarks/results/review-endurance.json', import.meta.url), json);
process.stdout.write(json);
