// Offline paired study of explicit Kubernetes RBAC rule edits. Build @shear/core first.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { parseAllDocuments, stringify } from 'yaml';
import { runRbacRepairFromStrings, verifyRbacRepairFromStrings } from '@shear/core';

const quick = process.argv.includes('--quick');
const replay = process.argv.includes('--check');
assert(process.argv.slice(2).every(arg => ['--quick', '--check'].includes(arg)) && !(quick && replay));
const samples = quick || replay ? 1 : 5;
const apiGroup = 'rbac.authorization.k8s.io';
const apiVersion = apiGroup + '/v1';
const namespace = 'matrix';
const serviceAccount = { namespace, name: 'reader' };
const metadata = { namespace, name: 'matrix-role' };
const binding = {
  apiVersion, kind: 'RoleBinding', metadata,
  roleRef: { apiGroup, kind: 'Role', name: metadata.name },
  subjects: [{ kind: 'ServiceAccount', ...serviceAccount }],
};
const verbs = ['get', 'update', 'patch', 'delete', 'list', 'watch', 'create', 'deletecollection'];
const resources = [
  'configmaps', 'services', 'pods', 'endpoints', 'events', 'persistentvolumeclaims',
  'resourcequotas', 'limitranges',
];
const cell = ({ verb, resource }) => verb + ':' + resource;

function fixture(n, scenario) {
  const rule = { apiGroups: [''], verbs: verbs.slice(0, n), resources: resources.slice(0, n) };
  if (n <= 4) rule.resourceNames = ['example'];
  const role = { apiVersion, kind: 'Role', metadata, rules: [rule] };
  const source = stringify(role) + '---\n' + stringify(binding);
  const matrix = rule.verbs.flatMap((verb, i) => rule.resources.map(resource => ({
    serviceAccount, namespace, apiGroup: '', resource, verb, name: i < 4 ? 'example' : '',
  })));
  const forbidden = {
    single: [matrix[0]],
    diagonal: [matrix[0], matrix[n + 1]],
    row: matrix.slice(0, n),
    unchanged: [{ ...matrix[0], resource: 'replicationcontrollers' }],
    immutable: [matrix[0]],
    contradiction: [matrix[0]],
  }[scenario];
  const remaining = matrix.filter(r => !forbidden.includes(r));
  const required = scenario === 'contradiction' ? matrix : remaining;
  return { source, rule, matrix, remaining, forbidden, required, scenario };
}

// Exact for this generator. No subject, name, API group or other scope changes
// are allowed. Expanding every rectangle also catches grants outside the matrix.
function checkMatrix(source, original, expected) {
  const docs = parseAllDocuments(source);
  assert.equal(docs.length, 2);
  const [role, actualBinding] = docs.map(d => {
    assert.deepEqual(d.errors, []);
    return d.toJS();
  });
  assert.deepEqual(actualBinding, binding);
  const { rules, ...header } = role;
  assert.deepEqual(header, { apiVersion, kind: 'Role', metadata });
  const actual = new Set();
  for (const { verbs, resources, ...scope } of rules) {
    assert.deepEqual(scope, {
      apiGroups: [''], ...(original.resourceNames ? { resourceNames: original.resourceNames } : {}),
    });
    assert.ok(Array.isArray(verbs) && verbs.length && Array.isArray(resources) && resources.length);
    for (const verb of verbs) for (const resource of resources) {
      assert.ok(original.verbs.includes(verb) && original.resources.includes(resource));
      actual.add(cell({ verb, resource }));
    }
  }
  assert.deepEqual(actual, new Set(expected.map(cell)));
  return rules.length;
}

function measure(f, expanded) {
  const { source, forbidden, required, scenario } = f;
  const contract = JSON.stringify({
    version: 1, scope: 'supplied-kubernetes-rbac', forbidden, required,
    ...(scenario === 'immutable' ? { edits: [] } : expanded ? { editCosts: { 'remove-rule-cell': 1 } } : {}),
  });
  const start = performance.now();
  const bundle = runRbacRepairFromStrings(source, contract);
  const solveMs = performance.now() - start;
  const receipt = JSON.stringify(bundle);
  const parsed = JSON.parse(receipt);
  const replayStart = performance.now();
  const verdict = verifyRbacRepairFromStrings(source, contract, parsed);
  const replayMs = performance.now() - replayStart;
  assert.ok(verdict.valid, verdict.errors.join(', '));
  // Every row and column in a hole case still contains a mandatory cell.
  const expectedCost = {
    single: expanded ? 1 : null, diagonal: expanded ? 2 : null,
    row: 1, unchanged: 0, immutable: null, contradiction: null,
  }[scenario];
  const { plan, patchedSource } = bundle;
  assert.equal(plan.status, expectedCost === null ? 'infeasible' : 'optimal');
  assert.equal(plan.cost, expectedCost);
  assert.equal(patchedSource === null, expectedCost === null);
  const rules = patchedSource === null ? null : checkMatrix(patchedSource, f.rule, f.remaining);
  return {
    status: plan.status, cost: plan.cost, rules,
    candidateBytes: patchedSource === null ? null : Buffer.byteLength(patchedSource),
    receiptBytes: Buffer.byteLength(receipt),
    solveMs: +solveMs.toFixed(3), replayMs: +replayMs.toFixed(3),
  };
}

const cases = [];
for (const n of [2, 4, 8]) {
  for (const scenario of ['single', 'diagonal', 'row', 'unchanged', 'immutable', 'contradiction']) {
    const f = fixture(n, scenario);
    checkMatrix(f.source, f.rule, f.matrix);
    const row = {
      n, scenario, sourceBytes: Buffer.byteLength(f.source),
      forbidden: f.forbidden.map(cell), requiredCount: f.required.length,
    };
    for (let i = quick ? 0 : -1; i < samples; i++) {
      for (const key of (i + cases.length) % 2 ? ['expanded', 'baseline'] : ['baseline', 'expanded']) {
        const { solveMs, replayMs, receiptBytes, ...result } = measure(f, key === 'expanded');
        if (i < 0) continue;
        row[key] ??= { result, receiptBytes: [], solveMs: [], replayMs: [] };
        assert.deepEqual(row[key].result, result);
        row[key].receiptBytes.push(receiptBytes);
        row[key].solveMs.push(solveMs);
        row[key].replayMs.push(replayMs);
      }
    }
    cases.push(row);
  }
}
const optimal = key => cases.filter(c => c[key].result.status === 'optimal').length;
const baseline = optimal('baseline');
const expanded = optimal('expanded');
const summary = {
  pairs: cases.length, baselineOptimal: baseline, expandedOptimal: expanded,
  percentagePointGain: +((expanded - baseline) * 100 / cases.length).toFixed(2),
  candidateCellsCheckedPerPass: cases.reduce((sum, c) => sum + c.n ** 2 *
    (Number(c.baseline.result.cost !== null) + Number(c.expanded.result.cost !== null)), 0),
};
console.log(summary);
if (replay) {
  const saved = JSON.parse(readFileSync(new URL('../benchmarks/results/rule-splitting.json', import.meta.url), 'utf8'));
  const stable = rows => rows.map(({ baseline, expanded, ...r }) => ({ ...r, baseline: baseline.result, expanded: expanded.result }));
  assert.deepEqual(saved.summary, summary);
  assert.deepEqual(stable(cases), stable(saved.cases));
} else if (!quick) {
  const output = { node: process.version, platform: process.platform, arch: process.arch, samples, summary, cases };
  writeFileSync(new URL('../benchmarks/results/rule-splitting.json', import.meta.url),
    JSON.stringify(output, null, 2) + '\n');
}
