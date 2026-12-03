// Offline study. Read only the committed manifests; use no credentials or cluster.
// Build core and CLI first. Run: node scripts/bench-rbac-applicability.mjs
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseAllDocuments } from 'yaml';
import { runRbacRepair, verifyRbacRepair } from '../packages/cli/dist/rbacRepair.js';

const corpus = fileURLToPath(new URL('../benchmarks/corpora/', import.meta.url));
const directory = join(corpus, 'cncf-production');
const sources = JSON.parse(readFileSync(join(corpus, 'SOURCES.json'), 'utf8')).sources;
const provenance = new Map(sources.map(s => [s.corpus, s]));
const temp = mkdtempSync(join(tmpdir(), 'shear-rbac-study-'));
const manifestFile = join(temp, 'source.yaml');
const specFile = join(temp, 'scope.json');
const synthetic = 'shear-applicability-check';
const request = (namespace, sa, name, verb) => ({
  serviceAccount: { namespace: sa.namespace, name: sa.name }, namespace,
  apiGroup: '', resource: 'configmaps', verb, name,
});
const probe = request(synthetic, { namespace: synthetic, name: synthetic }, synthetic, 'update');
const base = { version: 1, scope: 'supplied-namespaced-rbac' };
const identity = r => JSON.stringify([r.kind, r.metadata?.namespace, r.metadata?.name]);

function accepted(source) {
  writeFileSync(manifestFile, source);
  writeFileSync(specFile, JSON.stringify({ ...base, forbidden: [probe], required: [], edits: [] }));
  try {
    // A zero search budget still runs the adapter's actual source and model validation.
    runRbacRepair(manifestFile, specFile, { timeBudgetMs: 0 });
    return true;
  } catch {
    return false;
  }
}

function select(source, docs) {
  // No Kubernetes fields are defaulted, rewritten, or invented. Join the original document slices.
  return docs.map(d => source.slice(d.range[0], d.range[2]).replace(/^(?:---[^\S\n]*\r?\n)/, '')).join('\n---\n');
}

function allows(policy, name, verb) {
  const matches = (list, value) => list.includes('*') || list.includes(value);
  return matches(policy.apiGroups, '') && matches(policy.resources, 'configmaps') &&
    matches(policy.verbs, verb) && (!policy.resourceNames?.length || policy.resourceNames.includes(name));
}

function study(file) {
  const record = provenance.get('cncf-production/' + file);
  assert.ok(record, 'no provenance record for ' + file);
  const source = readFileSync(join(directory, file), 'utf8');
  const rawAccepted = accepted(source);
  const docs = parseAllDocuments(source);
  assert.ok(docs.every(d => !d.errors.length), 'invalid corpus YAML: ' + file);
  const parsed = docs.map(d => ({ doc: d, value: d.toJS() })).filter(r => r.value);
  const rbac = parsed.filter(r => ['Role', 'RoleBinding'].includes(r.value.kind));
  const namespacedAccepted = rbac.length > 0 && accepted(select(source, rbac.map(r => r.doc)));
  const roles = rbac.filter(r => r.value.kind === 'Role');
  const bindings = rbac.filter(r => r.value.kind === 'RoleBinding');
  const retained = new Set();
  for (const b of bindings) {
    if (!b.value.metadata?.namespace || b.value.roleRef?.kind !== 'Role') continue;
    const matches = roles.filter(r => r.value.metadata?.namespace === b.value.metadata.namespace &&
      r.value.metadata?.name === b.value.roleRef.name);
    if (matches.length !== 1 || !accepted(select(source, [matches[0].doc, b.doc]))) continue;
    retained.add(matches[0]); retained.add(b);
  }
  const kept = rbac.filter(r => retained.has(r));
  const projected = select(source, kept.map(r => r.doc));
  const projectionAccepted = kept.length > 0 && accepted(projected);
  const tasks = [];
  let testedBaselineNames = 0;
  if (projectionAccepted) {
    // Evaluate the union of all retained grants so alternative bindings still count.
    const bySubject = new Map();
    for (const r of kept.filter(r => r.value.kind === 'RoleBinding')) {
      const b = r.value;
      const role = kept.find(r => identity(r.value) === JSON.stringify(['Role', b.metadata.namespace, b.roleRef.name])).value;
      for (const sa of b.subjects ?? []) {
        const k = JSON.stringify([b.metadata.namespace, sa.namespace, sa.name]);
        if (!bySubject.has(k)) bySubject.set(k, { sa, ns: b.metadata.namespace, rules: [] });
        bySubject.get(k).rules.push(...role.rules);
      }
    }
    for (const { sa, ns, rules } of bySubject.values()) {
      // A synthetic object name covers unrestricted grants. Explicit names are taken from
      // supplied ConfigMap rules, whether or not a ConfigMap object exists in the file.
      const names = new Set([synthetic]);
      for (const r of rules) {
        if (!(r.apiGroups.includes('') || r.apiGroups.includes('*')) ||
            !(r.resources.includes('configmaps') || r.resources.includes('*'))) continue;
        for (const n of r.resourceNames ?? []) if (/^[a-z0-9](?:[-.a-z0-9]*[a-z0-9])?$/.test(n)) names.add(n);
      }
      for (const name of names) {
        testedBaselineNames++;
        if (!['get', 'update'].every(v => rules.some(r => allows(r, name, v)))) continue;
        const spec = { ...base, forbidden: [request(ns, sa, name, 'update')], required: [request(ns, sa, name, 'get')] };
        writeFileSync(manifestFile, projected);
        writeFileSync(specFile, JSON.stringify(spec));
        const bundle = runRbacRepair(manifestFile, specFile);
        assert.ok(verifyRbacRepair(manifestFile, specFile, bundle).valid, file + ': replay failed');
        if (bundle.plan.status === 'optimal') assert.ok(bundle.plan.cost > 0 && bundle.patchedSource);
        tasks.push({
          bindingNamespace: ns, serviceAccount: sa.namespace + '/' + sa.name, objectName: name,
          objectNameSource: name === synthetic ? 'synthetic' : 'manifest rule',
          status: bundle.plan.status, cost: bundle.plan.cost,
        });
      }
    }
  }
  return {
    file, upstream: record.repo, upstreamSource: record.sourceUrl ?? (record.url + '/tree/' + record.commitSha),
    commitSha: record.commitSha ?? null,
    fixtureSha256: createHash('sha256').update(source).digest('hex'),
    bytes: Buffer.byteLength(source), declaresCrdFiltering: /CRDs? omitted|non-CRD resources/i.test(source.split('\n')[0]),
    documents: parsed.length, rawAccepted, roles: roles.length, roleBindings: bindings.length,
    namespacedAccepted, projectionAccepted, projectedRoles: kept.filter(r => r.value.kind === 'Role').length,
    projectedRoleBindings: kept.filter(r => r.value.kind === 'RoleBinding').length,
    testedBaselineNames, tasks,
  };
}

try {
  const files = readdirSync(directory).filter(f => f.endsWith('.yaml')).sort().map(study);
  const count = predicate => files.filter(predicate).length;
  const sums = key => files.reduce((n, f) => n + f[key], 0);
  const tasks = files.flatMap(f => f.tasks);
  console.log(JSON.stringify({
    study: 'Offline applicability to existing checked-in distribution manifests; all access requirements are synthetic. No cluster was queried. Sources were not independently downloaded or compared with current upstream bytes.',
    definitions: {
      rawAccepted: 'Entire checked-in file accepted by the adapter.',
      namespacedAccepted: 'All Role and RoleBinding documents in the file accepted together, whether or not any complete grant remains.',
      projectionAccepted: 'At least one RoleBinding referencing a same-file Role was accepted with that Role, and the union of all such pairs was accepted. Other grants and cluster-scoped objects are outside this projection.',
      tasks: 'For each retained service account and binding namespace, require get and forbid update on the same named ConfigMap. Try all explicit ConfigMap rule names plus a synthetic object name. Count a repair attempt only when both operations are initially authorized.',
    },
    summary: {
      files: files.length, rawAcceptedFiles: count(f => f.rawAccepted), filesContainingNamespacedRbac: count(f => f.roles + f.roleBindings > 0),
      allNamespacedAcceptedFiles: count(f => f.namespacedAccepted), projectedFiles: count(f => f.projectionAccepted),
      totalNonemptyDocuments: sums('documents'), roles: sums('roles'), roleBindings: sums('roleBindings'),
      projectedRoles: sums('projectedRoles'), projectedRoleBindings: sums('projectedRoleBindings'),
      recordedUpstreamCommitFiles: count(f => f.commitSha), crdFilterMarkedFiles: count(f => f.declaresCrdFiltering),
      baselineRequestTuples: sums('testedBaselineNames'), initiallyPermittedReadAndWrite: tasks.length,
      filesWithInitiallyPermittedReadAndWrite: count(f => f.tasks.length),
      optimal: tasks.filter(t => t.status === 'optimal').length, infeasible: tasks.filter(t => t.status === 'infeasible').length,
      budget: tasks.filter(t => t.status === 'budget').length,
    }, files,
  }, null, 2));
} finally { rmSync(temp, { recursive: true, force: true }); }
