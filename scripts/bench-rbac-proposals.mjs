// No network, cluster, live policy or repair solver. The candidates are authored here.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { parseAllDocuments, stringify } from 'yaml';
import { compareRbacChangeFromStrings } from '@shear/core';

const quick = process.argv.includes('--quick');
const replay = process.argv.includes('--check');
assert(process.argv.slice(2).every(arg => ['--quick', '--check'].includes(arg)) && !(quick && replay));
const fixtures = new URL('../benchmarks/corpora/cncf-production/', import.meta.url);
const provenance = JSON.parse(readFileSync(new URL('../SOURCES.json', fixtures), 'utf8')).sources;
const sha = text => createHash('sha256').update(text).digest('hex');
const read = file => readFileSync(new URL(file, fixtures), 'utf8').replaceAll('\r\n', '\n');
const docs = text => parseAllDocuments(text).map(doc => {
  assert.deepEqual(doc.errors, []);
  return { value: doc.toJS(), raw: text.slice(doc.range[0], doc.range[2]) };
});
const spec = (forbidden, required = [], preserveOtherSupportedAccess = false) => JSON.stringify({
  version: 1, scope: 'supplied-kubernetes-rbac', defaultNamespace: 'default',
  forbidden: [forbidden], required, preserveOtherSupportedAccess,
});
const namespace = 'proposal-fixture';
const subject = { kind: 'Group', name: 'proposal-fixture-readers' };
const request = (name, verb = 'get') => ({ subject, namespace, apiGroup: '', resource: 'configmaps', name, verb });
const get = request('settings');
const update = request('settings', 'update');
const other = request('theme');
const extra = request('language');
const operations = { get, update, other, extra };
const asResource = q => ({ ...q, kind: 'resource' });

function append(source, grants) {
  const apiGroup = 'rbac.authorization.k8s.io';
  const apiVersion = apiGroup + '/v1';
  const metadata = { name: 'proposal-example', namespace };
  const rules = grants.map(key => ({
    apiGroups: [''], resources: ['configmaps'],
    resourceNames: [operations[key].name], verbs: [operations[key].verb],
  }));
  const role = { apiVersion, kind: 'Role', metadata, rules };
  const binding = { apiVersion, kind: 'RoleBinding', metadata,
    roleRef: { apiGroup, kind: 'Role', name: metadata.name }, subjects: [{ ...subject, apiGroup }] };
  return source + '\n---\n' + stringify(role) + '---\n' + stringify(binding);
}

// This is the entire truth table for an isolated Group and literal named grants.
// Every original distribution document is identical on both sides.
const controls = [
  ['intended', ['other', 'get'], true, 'pass', {}],
  ['missingRead', ['other'], false, 'fail', { missingRequired: [get], lost: [get] }],
  ['unchanged', ['get', 'update', 'other'], false, 'fail', { stillForbidden: [update] }],
  ['newName', ['get', 'other', 'extra'], false, 'fail', { added: [extra] }],
  ['optionalLoss', ['get'], false, 'pass', { lost: [other] }],
  ['strictLoss', ['get'], true, 'fail', { lost: [other] }],
];

const samples = [];
function check(group, name, source, contract, candidate, expected, verify) {
  const start = performance.now();
  const actual = compareRbacChangeFromStrings(source, contract, candidate);
  const elapsed = performance.now() - start;
  assert.equal(actual.status, expected, name);
  verify(actual);
  samples.push({ group, name, elapsed, expected, observed: actual.status, representatives: actual.representatives,
    inputSha256: sha(JSON.stringify([actual.sourceDigest, actual.contractDigest, actual.candidateDigest])),
    decisionSha256: sha(JSON.stringify(actual)),
  });
}

function exerciseControls(source) {
  assert(!source.includes(subject.name));
  const baseline = append(source, ['get', 'update', 'other']);
  for (const [name, keys, preserve, expected, differences] of controls) {
    check('appended', name, baseline, spec(update, [get], preserve), append(source, keys), expected, result => {
      for (const key of ['missingRequired', 'stillForbidden', 'added', 'lost']) {
        assert.deepEqual(result[key], (differences[key] ?? []).map(asResource), name + ' ' + key);
      }
      assert.deepEqual(result.removedForbidden, keys.includes('update') ? [] : [asResource(update)]);
      assert.deepEqual(result.decisions.map(d => [d.intent, d.before, d.after]), [
        ['required', true, keys.includes('get')], ['forbidden', true, keys.includes('update')],
      ]);
    });
  }
}

const noDiff = r => {
  for (const key of ['missingRequired', 'stillForbidden', 'added', 'lost', 'removedForbidden']) {
    assert.deepEqual(r[key], [], key);
  }
};
const ns = doc => doc.metadata.namespace || 'default';
function joinPair(role, binding) {
  return role.raw + (role.raw.endsWith('\n') ? '' : '\n') +
    (binding.raw.startsWith('---') ? '' : '---\n') + binding.raw;
}

// Select one operation by construction from the first grant of each isolated
// pair. Never infer ground truth from the implementation being evaluated.
function exercisePairs(documents, row) {
  for (const binding of documents.filter(d => d.value?.kind === 'RoleBinding')) {
    row.bindings++;
    const b = binding.value;
    if (b.roleRef.kind !== 'Role') { row.clusterRefs++; continue; }
    const role = documents.find(d => d.value?.kind === 'Role' &&
      d.value.metadata.name === b.roleRef.name && ns(d.value) === ns(b));
    if (!role) { row.unresolved++; continue; }
    const s = b.subjects?.[0];
    const rule = role.value.rules?.find(r => r.verbs?.length && r.apiGroups?.length && r.resources?.length);
    if (!s || !rule) { row.empty++; continue; }
    const caller = { kind: s.kind, name: s.name };
    if (s.kind === 'ServiceAccount') caller.namespace = s.namespace || ns(b);
    const q = { subject: caller, namespace: ns(b),
      apiGroup: rule.apiGroups[0] === '*' ? '' : rule.apiGroups[0],
      resource: rule.resources[0].replace('*', 'configmaps'),
      name: rule.resourceNames?.[0] ?? 'proposal-example',
      verb: rule.verbs[0] === '*' ? 'get' : rule.verbs[0] };
    const source = joinPair(role, binding);
    const [retired] = parseAllDocuments(binding.raw);
    retired.set('subjects', []);
    const removed = joinPair(role, { raw: retired.toString() });
    check('pairs', 'unchanged', source, spec(q), source, 'fail', result => {
      assert.deepEqual(result.stillForbidden, [asResource(q)]);
      assert.deepEqual(result.added, []);
      assert.deepEqual(result.lost, []);
    });
    check('pairs', 'retireBinding', source, spec(q), removed, 'pass', result => {
      assert.deepEqual(result.removedForbidden, [asResource(q)]);
      assert.deepEqual(result.added, []);
      assert.deepEqual(result.stillForbidden, []);
    });
    check('pairs', 'retainOperation', source, spec(update, [q]), removed, 'fail', result => {
      assert.deepEqual(result.missingRequired, [asResource(q)]);
      assert.deepEqual(result.added, []);
      assert(result.decisions.find(d => d.intent === 'required')?.before);
    });
    row.pairs++;
  }
}

// Explicitly pin the only known unsupported inputs. A new exception, a
// previously supported file dropping out or a resolved exclusion fails the run.
const unsupported = new Map([
  ...['flux2-install', 'keda-core', 'longhorn', 'metrics-server'].map(f => [f + '.yaml', 'externalRole']),
  ...['knative-serving', 'kyverno'].map(f => [f + '.yaml', 'aggregation']),
]);
const subset = ['ingress-nginx.yaml', 'kubernetes-dashboard.yaml', 'flux2-install.yaml',
  'knative-serving.yaml', 'istio-bookinfo.yaml', 'argocd-core-install.yaml'];
const rows = [];
for (const file of readdirSync(fixtures).sort()) {
  if (quick && !subset.includes(file)) continue;
  const source = read(file);
  const documents = docs(source);
  const meta = provenance.find(p => p.corpus === 'cncf-production/' + file);
  const row = { file, repo: meta.repo, commit: meta.commitSha ?? null, sha256: sha(source),
    hasRbac: documents.some(d => ['Role', 'ClusterRole', 'RoleBinding', 'ClusterRoleBinding'].includes(d.value?.kind)),
    abstention: unsupported.get(file) ?? null, bindings: 0, pairs: 0, clusterRefs: 0, unresolved: 0, empty: 0 };
  try {
    assert(!source.includes(subject.name));
    if (row.abstention) {
      const expected = row.abstention === 'externalRole' ? /Missing (Cluster)?Role / : /aggregationRule/;
      assert.throws(() => compareRbacChangeFromStrings(source, spec(update), source), expected);
    } else {
      check('identity', 'unchangedDistribution', source, spec(update), source, 'pass', noDiff);
      exerciseControls(source);
    }
    exercisePairs(documents, row);
    assert.equal(row.bindings, row.pairs + row.clusterRefs + row.unresolved + row.empty);
    rows.push(row);
  } catch (cause) {
    throw new Error('Failed proposal case for ' + file, { cause });
  }
}
assert.equal(rows.length, quick ? subset.length : 36);

// Inverse deltas from published distributions keep the suite fully offline.
// Digests were obtained independently from the upstream tags in the report.
const releases = [];
function release(project, scope, source, candidate, urls, hashes, contract, expected, verify) {
  assert.deepEqual([sha(source), sha(candidate)], hashes, project + ' upstream bytes');
  check('releases', project, source, contract, candidate, expected, verify);
  releases.push({ project, scope, urls, sha256: hashes, expected });
}
const dashboard = read('kubernetes-dashboard.yaml');
const settings = { subject: { kind: 'ServiceAccount', name: 'kubernetes-dashboard', namespace: 'kubernetes-dashboard' },
  namespace: 'kubernetes-dashboard', apiGroup: '', resource: 'configmaps', name: 'kubernetes-dashboard-settings' };
release('Dashboard', 'full manifests', dashboard.replace('dashboard:v2.7.0', 'dashboard:v2.6.1'), dashboard,
  ['2ce9133f71d80ce549e9b0493f1075de3e8d5d1a', '42deb6b32a27296ac47d1f9839a68fab6053e5fc']
    .map(commit => 'https://raw.githubusercontent.com/kubernetes/dashboard/' + commit + '/aio/deploy/recommended.yaml'),
  ['35fce6d87de49fc80223fc0ec465218b1c5c69c5dcc64fce1d33cc063fd101c0',
    '943ae40251f1ba64ef012c53271bf6766d1883dd024093e854567b56443764b8'],
  spec({ ...settings, verb: 'patch' }, [{ ...settings, verb: 'get' }], true), 'pass', noDiff);

const ingress = docs(read('ingress-nginx.yaml'))
  .filter(d => ['Role', 'RoleBinding'].includes(d.value?.kind) && d.value.metadata.name === 'ingress-nginx')
  .map(d => d.raw).join('');
const prior = ingress.replaceAll('1.15.1', '1.3.0')
  .replace('ingress-nginx-leader', 'ingress-controller-leader')
  .replace(/- apiGroups:\n  - discovery\.k8s\.io[^]*?\n---/, '---')
  .replace('- apiGroups:\n  - coordination.k8s.io', `- apiGroups:
  - ""
  resourceNames:
  - ingress-controller-leader
  resources:
  - configmaps
  verbs:
  - get
  - update
- apiGroups:
  - ""
  resources:
  - configmaps
  verbs:
  - create
- apiGroups:
  - coordination.k8s.io`);
const leader = { subject: { kind: 'ServiceAccount', name: 'ingress-nginx', namespace: 'ingress-nginx' },
  namespace: 'ingress-nginx', apiGroup: '', resource: 'configmaps', name: 'ingress-controller-leader' };
release('Ingress NGINX', 'Role + RoleBinding named ingress-nginx', prior, ingress,
  ['e222b74b9e1055e34259eab0281974af77281df6', '0a5901f3c64f11e92e487799b8da3f00cca37515']
    .map(commit => 'https://raw.githubusercontent.com/kubernetes/ingress-nginx/' +
      commit + '/deploy/static/provider/cloud/deploy.yaml'),
  ['9a2d908945c29ba20a82e426698ab230594e25d96c091cdf6563f583602581e6',
    'ea488c0941175c3dfa0d0d0835ade60c8877cd3493e33cb8bb14cabe525e0f99'],
  spec({ ...leader, verb: 'update' }, [{ ...leader, verb: 'get' }]), 'fail', r => {
    assert.deepEqual(r.missingRequired, []);
    assert.deepEqual(r.stillForbidden, []);
    assert.deepEqual(r.removedForbidden, [asResource({ ...leader, verb: 'update' })]);
    // Unrestricted names use an implementation-chosen representative.
    const signatures = requests => [...new Set(requests.map(q =>
      [q.apiGroup, q.resource, q.resource === 'leases' ? q.name : '*', q.verb].join('/')))].sort();
    assert.deepEqual(signatures(r.added), [
      'coordination.k8s.io/leases/ingress-nginx-leader/get',
      'coordination.k8s.io/leases/ingress-nginx-leader/update',
      ...['get', 'list', 'watch'].map(verb => 'discovery.k8s.io/endpointslices/*/' + verb),
    ]);
    assert.deepEqual(signatures(r.lost), [
      '/configmaps/*/create',
      'coordination.k8s.io/leases/ingress-controller-leader/get',
      'coordination.k8s.io/leases/ingress-controller-leader/update',
    ]);
  });

function summarize(records) {
  const ms = records.map(r => r.elapsed).sort((a, b) => a - b);
  const at = p => +ms[Math.ceil(ms.length * p) - 1].toFixed(3);
  return {
    checks: records.length, matched: records.filter(r => r.expected === r.observed).length,
    pass: records.filter(r => r.expected === 'pass').length,
    fail: records.filter(r => r.expected === 'fail').length,
    maxRepresentatives: Math.max(...records.map(r => r.representatives)),
    latencyMs: { p50: at(0.5), p95: at(0.95), max: at(1) },
  };
}
const sum = key => rows.reduce((total, row) => total + row[key], 0);
const result = {
  schema: 1, quick, runtime: { node: process.version, platform: process.platform, arch: process.arch },
  defaultNamespace: 'default', coverage: {
    files: rows.length, withRbac: rows.filter(r => r.hasRbac).length,
    supported: rows.filter(r => !r.abstention).length,
    supportedWithRbac: rows.filter(r => r.hasRbac && !r.abstention).length,
    abstentions: rows.filter(r => r.abstention).length,
    roleBindings: sum('bindings'), testedRolePairs: sum('pairs'),
    referencesClusterRole: sum('clusterRefs'), unresolvedRole: sum('unresolved'), emptyPairs: sum('empty'),
  },
  checks: summarize(samples),
  byGroup: Object.fromEntries(['identity', 'appended', 'pairs', 'releases'].map(group =>
    [group, summarize(samples.filter(s => s.group === group))])),
  releases, rows, decisions: samples.map(({elapsed, ...sample}) => sample),
};
const output = JSON.stringify(result, null, 2) + '\n';
const target = new URL('../benchmarks/results/rbac-proposals.json', import.meta.url);
if (replay) {
  const stable = data => JSON.parse(JSON.stringify(data,
    (key, value) => ['runtime', 'latencyMs'].includes(key) ? undefined : value));
  assert.deepEqual(stable(result), stable(JSON.parse(readFileSync(target, 'utf8'))));
} else if (!quick) writeFileSync(target, output);
console.log(JSON.stringify({ ...result, decisions: undefined, rows: undefined, releases: undefined }, null, 2));
