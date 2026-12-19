// Offline, bounded correctness benchmark. No live cluster or external commands.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { parseAllDocuments, stringify } from 'yaml';
import * as core from '@shear/core';

const quick = process.argv.includes('--quick');
const replayRecorded = process.argv.includes('--check');
assert(process.argv.slice(2).every(arg => ['--quick', '--check'].includes(arg)) && !(quick && replayRecorded));
const seed = 0x5ea12026;
let state = seed;
function random(n) {
  state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
  return Math.floor((state / 2 ** 32) * n);
}
const read = file => readFileSync(new URL('../' + file, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
const parse = source => parseAllDocuments(source).map(doc => {
  assert.deepEqual(doc.errors, []);
  return doc.toJS();
});
const serialize = docs => docs.map(doc => stringify(doc, { aliasDuplicateObjects: false })).join('---\n');
const same = (a, b) => a.namespace === b.namespace && a.name === b.name;
const identity = ({ namespace, name }) => ({ namespace, name });
const costOf = edits => edits.reduce((total, e) => total + e.cost, 0);

// Reference implementation on ordinary manifest objects. Evaluate the original
// rule indices together so one deletion cannot shift another edit's target.
function patch(docs, edits) {
  return docs.map(doc => {
    const local = edits.filter(e => same(e, doc.metadata));
    if (doc.kind === 'RoleBinding') {
      return { ...doc, subjects: doc.subjects.filter(s =>
        !local.some(e => e.op === 'remove-binding-subject' && same(e.subject, s))) };
    }
    assert.equal(doc.kind, 'Role');
    const rules = doc.rules.flatMap((rule, i) => {
      const changes = local.filter(e => e.ruleIndex === i);
      if (changes.some(e => e.op === 'remove-role-rule')) return [];
      const verbs = rule.verbs.filter(v => !changes.some(e => e.verb === v));
      return verbs.length ? [{ ...rule, verbs }] : [];
    });
    return { ...doc, rules };
  });
}

// Count every matching grant so greedy can make progress on redundant support.
function grants(docs, q) {
  let total = 0;
  for (const binding of docs) {
    if (binding.kind !== 'RoleBinding' || binding.metadata.namespace !== q.namespace ||
        !binding.subjects.some(s => s.kind === 'ServiceAccount' && same(s, q.serviceAccount))) continue;
    const role = docs.find(d => d.kind === 'Role' && d.metadata.namespace === q.namespace &&
      d.metadata.name === binding.roleRef.name);
    for (const r of role.rules) {
      if (r.apiGroups.includes(q.apiGroup) && r.resources.includes(q.resource) &&
          r.verbs.includes(q.verb) && (!r.resourceNames?.length || r.resourceNames.includes(q.name))) total++;
    }
  }
  return total;
}
const preserves = (docs, spec) => spec.required.every(q => grants(docs, q) > 0);
const outstanding = (docs, spec) => spec.forbidden.reduce((n, q) => n + grants(docs, q), 0);
const valid = (docs, spec) => preserves(docs, spec) && outstanding(docs, spec) === 0;
const min = (a, b) => a === null ? b : Math.min(a, b);

function enumerate(docs, spec) {
  const { edits } = spec;
  assert(edits.length <= 12);
  let cost = null, count = 0;
  const choices = edits.map(({ id }) => ({ id, forcedCost: null, excludedCost: null }));
  for (let mask = 0; mask < 2 ** edits.length; mask++) {
    const selected = edits.filter((_, i) => mask & (1 << i));
    if (!valid(patch(docs, selected), spec)) continue;
    const value = costOf(selected);
    if (cost === null || value < cost) {
      cost = value;
      count = 0;
    }
    if (value === cost) count++;
    choices.forEach((choice, i) => {
      const key = mask & (1 << i) ? 'forcedCost' : 'excludedCost';
      choice[key] = min(choice[key], value);
    });
  }
  for (const c of choices) {
    c.frequency = c.forcedCost !== cost ? 'never' : c.excludedCost === cost ? 'sometimes' : 'always';
  }
  return { cost, count: String(count), choices, subsets: 2 ** edits.length };
}

function greedy(docs, spec) {
  let left = outstanding(docs, spec);
  const selected = [];
  for (const e of [...spec.edits].sort((a, b) => a.cost - b.cost)) {
    if (!left) break;
    const candidate = patch(docs, [...selected, e]);
    const remaining = outstanding(candidate, spec);
    if (remaining < left && preserves(candidate, spec)) {
      selected.push(e);
      left = remaining;
    }
  }
  return valid(patch(docs, selected), spec) ? costOf(selected) : null;
}

const contract = (edits, forbidden, required = []) =>
  ({ version: 1, scope: 'supplied-namespaced-rbac', edits, forbidden, required });
const request = (serviceAccount, name, verb = 'update', namespace = 'team') =>
  ({ serviceAccount, namespace, apiGroup: '', resource: 'configmaps', name, verb });
const account = i => ({ namespace: 'ops', name: 'bot-' + i });
function pair(index, subjects, names) {
  const apiGroup = 'rbac.authorization.k8s.io';
  const apiVersion = apiGroup + '/v1';
  const metadata = { namespace: 'team', name: 'access-' + index };
  const rules = names.map(name => ({
    apiGroups: [''], resources: ['configmaps'], verbs: ['update'], resourceNames: [name],
  }));
  return [
    { apiVersion, kind: 'Role', metadata, rules },
    { apiVersion, kind: 'RoleBinding', metadata, roleRef: { apiGroup, kind: 'Role', name: metadata.name },
      subjects: subjects.map(s => ({ kind: 'ServiceAccount', ...s })) },
  ];
}
function candidates(docs) {
  return docs.flatMap(d => d.kind === 'Role'
    ? d.rules.map((_, ruleIndex) => ({ ...identity(d.metadata), op: 'remove-role-rule', ruleIndex }))
    : d.subjects.map(s => ({ ...identity(d.metadata), op: 'remove-binding-subject', subject: identity(s) })))
    .map((e, i) => ({ ...e, id: 'edit-' + i, cost: 1 }));
}

function generated(i) {
  const people = Array.from({ length: 2 + random(2) }, (_, n) => account(n));
  const names = ['alpha', 'beta', 'gamma'];
  const subset = xs => xs.filter((_, j) => !j || random(3));
  const docs = [...pair(0, people, names), ...pair(1, subset(people), subset(names))];
  const forbidden = [], required = [];
  const preserveAll = i % 5 === 0;
  for (const person of people) {
    for (const name of names) {
      const draw = random(5);
      if (!forbidden.length || draw < 2) forbidden.push(request(person, name));
      else if (preserveAll || draw < 4) required.push(request(person, name));
    }
  }
  const edits = candidates(docs).filter(() => i % 3 || random(3));
  if (i % 4) for (const edit of edits) edit.cost += random(6);
  // The first Role grants every pair in the finite matrix. On these cases
  // leave the complement implicit in the API and explicit in the oracle.
  const spec = contract(edits, forbidden, preserveAll ? [] : required);
  if (preserveAll) spec.preserveOtherSupportedAccess = true;
  return { id: 'generated-' + i, source: serialize(docs), spec, required };
}

function independentPairs(n) {
  const docs = [], forbidden = [];
  for (let i = 0; i < n; i++) {
    const name = 'config-' + i;
    docs.push(...pair(i, [account(i)], [name]));
    forbidden.push(request(account(i), name));
  }
  const edits = candidates(docs);
  return { id: 'independent-' + n, source: serialize(docs), spec: contract(edits, forbidden),
    analytic: { cost: n, count: String(2n ** BigInt(n)), subsets: 0,
      choices: edits.map(({ id }) => ({ id, forcedCost: n, excludedCost: n, frequency: 'sometimes' })) } };
}

function* cases() {
  yield { id: 'example', source: read('examples/rbac-repair/access.yaml'),
    spec: JSON.parse(read('examples/rbac-repair/contract.json')) };
  const people = [account(0), account(1), account(2)];
  const docs = pair(0, people, ['alpha']);
  const edits = candidates(docs);
  edits[0].cost = 2; // Three individually cheaper removals cost more together.
  const source = serialize(docs);
  const forbidden = people.map(p => request(p, 'alpha'));
  yield { id: 'shared', source, spec: contract(edits, forbidden) };
  yield { id: 'restricted', source, spec: contract(edits.slice(2), forbidden) };
  yield { id: 'noop', source, spec: contract(edits, [request(account(0), 'beta')], forbidden) };
  yield { id: 'tie', source, spec: contract(edits, forbidden.slice(0, 2)) };
  for (let i = 0; i < (quick ? 16 : 256); i++) yield generated(i);
  for (const [file, object, name] of [
    ['kubernetes-dashboard', 'kubernetes-dashboard', 'kubernetes-dashboard-settings'],
    ['aws-cluster-autoscaler', 'cluster-autoscaler', 'cluster-autoscaler-status'],
    ['tekton-pipelines', 'tekton-pipelines-resolvers-namespace-rbac', 'fixture'],
  ]) {
    const path = 'benchmarks/corpora/cncf-production/' + file + '.yaml';
    const docs = parse(read(path)).filter(d => ['Role', 'RoleBinding'].includes(d?.kind) && d.metadata.name === object);
    assert.equal(docs.length, 2);
    const role = docs.find(d => d.kind === 'Role');
    const binding = docs.find(d => d.kind === 'RoleBinding');
    const namespace = role.metadata.namespace;
    const sa = identity(binding.subjects[0]);
    const ruleIndex = role.rules.findIndex(r => r.resources.includes('configmaps') && r.verbs.includes('update'));
    assert(ruleIndex >= 0);
    const edits = [
      { id: 'unbind', cost: 1, op: 'remove-binding-subject', namespace, name: object, subject: sa },
      { id: 'narrow', cost: 3, op: 'remove-rule-verb', namespace, name: object, ruleIndex, verb: 'update' },
    ];
    yield { id: file, path, source: serialize(docs), spec: contract(edits,
      [request(sa, name, 'update', namespace)], [request(sa, name, 'get', namespace)]) };
  }
  yield independentPairs(64);
}

function checkSelection(ids, docs, spec, cost) {
  const selected = spec.edits.filter(e => ids.includes(e.id));
  assert.equal(selected.length, ids.length);
  assert.equal(costOf(selected), cost);
  const expected = patch(docs, selected);
  assert(valid(expected, spec));
  return expected;
}

function check({ source, spec: input, required = input.required, analytic, id, path }) {
  const docs = parse(source);
  const json = JSON.stringify(input);
  const spec = { ...input, required };
  const expected = analytic ?? enumerate(docs, spec);
  const baseline = analytic ? null : greedy(docs, spec);
  if (baseline !== null) assert(expected.cost !== null && baseline >= expected.cost);
  if (id === 'shared') assert.deepEqual([expected.cost, baseline], [2, 3]);
  if (id === 'tie') assert.equal(expected.count, '2');
  if (id === 'restricted') assert.equal(expected.cost, null);
  if (id === 'noop') assert.equal(expected.cost, 0);
  if (path || id === 'example') assert.equal(expected.cost, 3);

  const start = performance.now();
  const review = core.reviewRbacRepairFromStrings(source, json, { timeBudgetMs: 10000 });
  const { bundle, choices, alternative, protectedRequests } = review;
  const planned = performance.now();
  const result = core.verifyRbacRepairFromStrings(source, json, bundle);
  const end = performance.now();
  assert(result.valid, result.errors.join(', '));
  const reportCheck = core.verifyRbacReviewFromStrings(source, json, JSON.parse(JSON.stringify(review)), { timeBudgetMs: 10000 });
  assert(reportCheck.valid, reportCheck.errors.join(', '));
  assert.equal(protectedRequests, required.length);
  if (expected.count === '0' || expected.count === '1') assert.equal(alternative, null);
  const status = expected.cost === null ? 'infeasible' : 'optimal';
  assert.equal(bundle.plan.status, status);
  assert.equal(bundle.plan.cost, expected.cost);
  assert.equal(choices.status, status);
  if (status === 'infeasible') {
    assert.equal(bundle.plan.selectedCutIds, null);
    assert.equal(bundle.patchedSource, null);
  } else {
    assert.equal(choices.cost, expected.cost);
    assert.equal(choices.count, expected.count);
    const byId = (a, b) => a.id.localeCompare(b.id);
    assert.deepEqual([...choices.choices].sort(byId), [...expected.choices].sort(byId));
    const selected = bundle.plan.selectedCutIds;
    const candidate = parse(bundle.patchedSource);
    assert.deepEqual(candidate, checkSelection(selected, docs, spec, expected.cost));
    assert(valid(candidate, spec));
    if (expected.count === '1') assert.equal(choices.witness, null);
    else {
      const other = checkSelection(choices.witness, docs, spec, expected.cost);
      assert.notDeepEqual([...selected].sort(), [...choices.witness].sort());
      assert.deepEqual([...alternative.plan.selectedCutIds].sort(), [...choices.witness].sort());
      assert.deepEqual(parse(alternative.patchedSource), other);
      const replay = core.verifyRbacRepairFromStrings(source, json, alternative);
      assert(replay.valid, replay.errors.join(', '));
    }
  }
  if (analytic) assert.equal(choices.stats.components, 64);
  return {
    id, path, status, cost: expected.cost, count: expected.count, subsets: expected.subsets,
    decisionSha256: createHash('sha256').update(JSON.stringify([choices, review.catalog, review.conflict])).digest('hex'),
    implicit: input.preserveOtherSupportedAccess,
    editChecks: status === 'optimal' ? spec.edits.length : 0, baseline,
    required: status === 'optimal' ? spec.required.length : 0,
    reviewMs: planned - start, replayMs: end - planned, states: choices.stats.states,
  };
}

function summarize(rows) {
  const feasible = rows.filter(r => r.status === 'optimal');
  const solved = feasible.filter(r => r.baseline !== null);
  const sum = key => rows.reduce((acc, r) => acc + r[key], 0);
  function time(key) {
    const values = rows.map(r => r[key]).sort((a, b) => a - b);
    const percentile = p => +values[Math.ceil(values.length * p) - 1].toFixed(3);
    return { p50: percentile(0.5), p95: percentile(0.95), max: percentile(1) };
  }
  return {
    cases: rows.length, enumeratedSubsets: sum('subsets'), verifiedPrimaryReceipts: rows.length,
    optimal: feasible.length, infeasible: rows.length - feasible.length,
    tiedWithVerifiedAlternative: feasible.filter(r => r.count !== '1').length,
    primaryPatchesChecked: feasible.length,
    preserveOtherSupportedAccessCases: rows.filter(r => r.implicit).length,
    requiredRequestsCheckedOnPatches: sum('required'), editsCheckedBothWays: sum('editChecks'),
    greedyOnFeasible: {
      optimal: solved.filter(r => r.baseline === r.cost).length,
      moreExpensive: solved.filter(r => r.baseline > r.cost).length,
      stalled: feasible.length - solved.length,
      summedExcessCost: solved.reduce((acc, r) => acc + r.baseline - r.cost, 0),
    },
    reviewMs: time('reviewMs'), replayMs: time('replayMs'),
  };
}

const rows = [];
const inputs = createHash('sha256');
for (const item of cases()) {
  inputs.update(JSON.stringify([item.id, item.source, item.spec]) + '\n');
  try {
    rows.push(check(item));
  } catch (cause) {
    throw new Error('Failed ' + item.id + ' with seed ' + seed, { cause });
  }
}
const small = rows.slice(0, -1);
const scale = rows.at(-1);
const report = {
  schema: 1, quick, seed, inputsSha256: inputs.digest('hex'),
  decisions: rows.map(({reviewMs, replayMs, ...decision}) => decision),
  runtime: { node: process.version, platform: process.platform, arch: process.arch },
  syntheticAndExample: summarize(small.filter(r => !r.path)),
  manifestPairsWithSyntheticContracts: {
    sources: small.filter(r => r.path).map(r => r.path),
    ...summarize(small.filter(r => r.path)),
  },
  analytic: {
    independentPairs: 64, cost: scale.cost, optimalEditSets: scale.count,
    editsCheckedBothWays: scale.editChecks, states: scale.states,
    reviewMs: +scale.reviewMs.toFixed(3), replayMs: +scale.replayMs.toFixed(3),
  },
};
const output = JSON.stringify(report, null, 2) + '\n';
const target = new URL('../benchmarks/results/repair-choices.json', import.meta.url);
if (replayRecorded) {
  const stable = data => JSON.parse(JSON.stringify(data,
    (key, value) => ['runtime', 'reviewMs', 'replayMs'].includes(key) ? undefined : value));
  assert.deepEqual(stable(report), stable(JSON.parse(readFileSync(target, 'utf8'))));
} else if (!quick) writeFileSync(target, output);
console.log(JSON.stringify({ ...report, decisions: undefined }, null, 2));
