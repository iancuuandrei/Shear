// Offline differential regression check. No benchmark timers or policy writes.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import * as current from '../packages/core/dist/index.js';

const { values: { quick, write } } = parseArgs({ options: {
  quick: { type: 'boolean' }, write: { type: 'boolean' },
} });
const root = new URL('../', import.meta.url);
const file = name => new URL(name, root);
const text = name => readFileSync(file(name), 'utf8').replaceAll('\r\n', '\n');
const sha = value => createHash('sha256').update(value).digest('hex');
const hashFile = name => sha(readFileSync(file(name)));
const saved = 'dist/latency-before/';
const core = 'node_modules/@shear/core/dist/';
const snapshot = file(saved + core + 'index.js');
const paired = existsSync(snapshot);
assert(!write || (!quick && paired), '--write requires a full run and a prior snapshot');
assert(quick || paired, 'Missing baseline. Run --quick for local session checks without a snapshot.');
assert.equal(typeof current.createRbacReviewSession, 'function', 'Rebuild @shear/core first');
const engine = 'engine/rbacRepair.js';
const currentHash = hashFile('packages/core/dist/' + engine);
if (paired) {
  const manifest = JSON.parse(text(saved + 'baseline.json'));
  for (const leaf of [engine, 'engine/repairChoices.js']) {
    assert.equal(hashFile(saved + core + leaf), manifest.fingerprint[core + leaf], 'Snapshot has changed: ' + leaf);
  }
  assert.notEqual(currentHash, manifest.fingerprint[core + engine], 'Snapshot contains the current engine');
}
const prior = paired ? await import(snapshot.href) : current;
const session = current.createRbacReviewSession();
const budget = { timeBudgetMs: 30_000 };
const full = 'supplied-kubernetes-rbac';
const source = text('examples/rbac-repair/access.yaml');
const legacy = JSON.parse(text('examples/rbac-repair/contract.json'));
const spec = { version: 1, scope: full, forbidden: legacy.forbidden, required: legacy.required };
const split = text('examples/rbac-split/access.yaml');
const splitSpec = JSON.parse(text('examples/rbac-split/contract.json'));
const rows = [];
const wire = value => JSON.stringify(value, (k, v) => k === 'elapsedMs' ? undefined : v);
function capture(fn) {
  try { return { value: fn() }; }
  catch (error) { return { error: { name: error.name, message: error.message } }; }
}
function match(label, left, right) {
  if (left.error || right.error) assert.deepEqual(right.error, left.error, label + ' exception');
  const a = wire(left), b = wire(right);
  if (a !== b) {
    let i = 0;
    while (a[i] === b[i]) i++;
    throw new Error(label + ' serialized difference at ' + i + ': ' + a.slice(i, i + 120) + ' vs ' + b.slice(i, i + 120));
  }
}

// Change objects in the caller's possession, including nested identities and arrays.
// A subsequent result must still serialize to the pristine stateless response.
function mutate(value) {
  if (!value || typeof value !== 'object') return;
  for (const v of Object.values(value)) mutate(v);
  if (Array.isArray(value)) value.length = 0;
  else for (const k of Object.keys(value)) value[k] = null;
}

function check(id, yaml, policy, { candidate, invalid = false, limits, corpus = false } = {}) {
  const contract = JSON.stringify(policy);
  const review = api => api.reviewRbacRepairFromStrings(yaml, contract, budget);
  const baseline = capture(() => review(prior));
  if (paired) match(id + ' review', baseline, capture(() => review(current)));
  const reused = capture(() => session.review(yaml, contract, budget));
  match(id + ' session review', baseline, reused);
  assert.equal(!!baseline.error, invalid, id + ' unexpected review outcome: ' + baseline.error?.message);
  const row = { id, source: sha(yaml), contract: sha(contract), review: sha(wire(baseline)),
    status: baseline.error ? 'rejected' : baseline.value.choices.status };
  if (!invalid) {
    const report = JSON.parse(JSON.stringify(reused.value));
    const verify = api => ({
      proof: api.verifyRbacRepairFromStrings(yaml, contract, report.bundle),
      review: api.verifyRbacReviewFromStrings(yaml, contract, report, budget),
      ...(report.alternative && { alternative: api.verifyRbacRepairFromStrings(yaml, contract, report.alternative) }),
    });
    const replay = verify(current);
    if (paired) match(id + ' proof replay', verify(prior), replay);
    for (const [kind, verdict] of Object.entries(replay)) {
      assert.equal(verdict.valid, true, id + ' ' + kind + ': ' + verdict.errors.join(', '));
    }
    row.verification = sha(wire(replay));
    if (!corpus) {
      mutate(reused.value);
      match(id + ' after review mutation', baseline, capture(() => session.review(yaml, contract, budget)));
    }
  }
  const proposed = candidate ?? baseline.value?.bundle.patchedSource ?? yaml;
  const args = [yaml, contract, proposed, limits];
  const expected = capture(() => prior.compareRbacChangeFromStrings(...args));
  if (paired) match(id + ' compare', expected, capture(() => current.compareRbacChangeFromStrings(...args)));
  const actual = capture(() => session.compare(...args));
  match(id + ' session compare', expected, actual);
  if (!corpus && !actual.error) {
    mutate(actual.value);
    match(id + ' after comparison mutation', expected, capture(() => session.compare(...args)));
  }
  row.candidate = sha(proposed);
  row.comparison = sha(wire(expected));
  row.verdict = expected.error ? 'rejected' : expected.value.status;
  if (invalid) assert(expected.error, id + ' unexpectedly accepted invalid source');
  else if (expected.error && !limits && !corpus && !candidate) assert.fail(id + ': ' + expected.error.message);
  rows.push(row);
  return row;
}

check('legacy', source, legacy);
check('same-source-new-scope', source, spec);
check('changed-cost', source, { ...legacy, edits: legacy.edits.map(e => ({ ...e, cost: e.cost + 4 })) });
check('immutable', source, { ...spec, edits: [] });
check('split', split, splitSpec);
check('split-disabled', split, { ...splitSpec, editCosts: undefined });
check('split-restored', split, splitSpec);
const noNamespace = source.replaceAll('  namespace: payments\n', '');
for (const ns of ['payments', 'operations', undefined, 'payments']) {
  check('default-' + rows.length + '-' + ns, noNamespace, { ...spec, defaultNamespace: ns }, { invalid: !ns });
}
const alias = source.replace('[release-info]', '&names [release-info]').replace('resourceNames: [release-info]', 'resourceNames: *names');
const ambiguous = source.replaceAll('[release-info]', '[yes]');
const directives = source.replace('\n---\n', '\n...\n%YAML 1.1\n---\n');
for (const policy of [legacy, spec]) {
  const variants = [
    ['comments', '# header\n' + source.replace('---', '--- # binding') + '# end\n'],
    ['ends', '---\n' + source.replace('---', '...\n---') + '...\n'],
    ['crlf', source.replaceAll('\n', '\r\n')],
    ['anchor', source.replace('[release-info]', '&names [release-info]')],
    ['quoted', source.replaceAll('[release-info]', '["yes"]')],
    ['ambiguous', ambiguous, true],
    ['alias', alias, true],
    ['directive', directives, true],
    ['directive-first', '%YAML 1.2\n---\n' + source, true],
    ['two-errors', ambiguous + '---\nbroken: [\n', true],
    ['duplicate', source + '---\n' + source, true],
  ];
  for (const [name, yaml, invalid] of variants) check(policy.scope + '/' + name, yaml, policy, { invalid });
}
check('empty-trailing', source + '---\n', spec);
check('empty-leading-unchanged', '---\n---\n' + source, { ...spec, edits: [] });
check('mixed', 'kind: ConfigMap\napiVersion: v1\nmetadata: {name: sample}\ndata: {status: "yes"}\n---\n' + source, spec);
for (const [name, candidate, verdict] of [
  ['different-name', source.replaceAll('[release-info]', '[preview]'), 'fail'],
  ['different-account', source.replace('release-bot', 'worker'), 'fail'],
  ['invalid', alias, 'rejected'],
  ['wildcard', source.replace('[get]', '["*"]'), 'fail'],
  ['unchanged', source, 'fail'],
]) assert.equal(check('candidate-' + name, source, spec, { candidate }).verdict, verdict);
assert.equal(check('limited', source, spec, { limits: { maxRepresentatives: 1 } }).verdict, 'rejected');
assert.equal(check('restored', source, spec).verdict, 'pass');

if (!quick) {
  const dir = 'benchmarks/corpora/cncf-production/';
  const files = readdirSync(file(dir)).filter(f => f.endsWith('.yaml')).sort();
  const study = JSON.parse(text('benchmarks/results/rbac-applicability.json')).files;
  assert.equal(files.length, 36);
  assert.deepEqual(files, study.map(f => f.file).sort());
  for (const name of files) {
    const fixture = study.find(f => f.file === name);
    const task = fixture.fullBundleTasks[0];
    const yaml = text(dir + name);
    assert.equal(sha(yaml), fixture.fixtureSha256, name + ' fixture drift');
    const [namespace, account] = task?.serviceAccount.split('/') ?? ['parity', name.slice(0, -5)];
    const q = { serviceAccount: { namespace, name: account }, namespace: task?.bindingNamespace ?? 'parity',
      apiGroup: task?.apiGroup ?? '', resource: task?.resource ?? 'configmaps', name: task?.objectName ?? 'sample' };
    const policy = { version: 1, scope: full, forbidden: [{ ...q, verb: 'update' }],
      required: task ? [{ ...q, verb: 'get' }] : [], ...(!fixture.rawAccepted && { defaultNamespace: 'default' }) };
    check(name, yaml, policy, { corpus: true, invalid: !fixture.rawAcceptedWithDefaultNamespace });
  }
}

const stats = session.stats();
assert(stats.hits > 0 && stats.misses > 0 && stats.entries <= 2);
session.clear();
assert.deepEqual(session.stats(), { hits: 0, misses: 0, entries: 0, retainedChars: 0 });
const uncached = current.createRbacReviewSession({ maxRetainedChars: 0 });
uncached.compare(source, JSON.stringify(spec), source);
assert.equal(uncached.stats().entries, 0);
const original = current.reviewRbacRepairFromStrings(source, JSON.stringify(legacy), budget);
original.bundle.patchedSource += '# tampered\n';
for (const api of new Set([prior, current])) {
  assert.equal(api.verifyRbacRepairFromStrings(source, JSON.stringify(legacy), original.bundle).valid, false);
  assert.equal(api.verifyRbacReviewFromStrings(source, JSON.stringify(legacy), original, budget).valid, false);
}
const result = {
  paired, corpus: quick ? 0 : 36, cases: rows.length, verified: rows.filter(r => r.verification).length,
  rejectedReviews: rows.filter(r => r.status === 'rejected').length,
  rejectedComparisons: rows.filter(r => r.verdict === 'rejected').length,
  priorEngineSha256: paired ? hashFile(saved + core + engine) : null, currentEngineSha256: currentHash,
  snapshotLockSha256: paired ? JSON.parse(text(saved + 'baseline.json')).lock : null,
  currentLockSha256: hashFile('package-lock.json'),
  session: stats, mismatches: 0,
};
if (write) writeFileSync(file('benchmarks/results/policy-parity.json'), JSON.stringify({ ...result, rows }, null, 2) + '\n');
console.log(JSON.stringify(result, null, 2));
