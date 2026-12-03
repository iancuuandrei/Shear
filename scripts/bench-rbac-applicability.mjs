// Offline study. Read only the committed manifests; use no credentials or cluster.
// Build core and CLI first. Run: node scripts/bench-rbac-applicability.mjs
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseAllDocuments } from 'yaml';
import {
  runRbacRepair,
  runRbacRepairFromStrings,
  verifyRbacRepair,
  verifyRbacRepairFromStrings,
} from '../packages/cli/dist/rbacRepair.js';

const corpus = fileURLToPath(new URL('../benchmarks/corpora/', import.meta.url));
const directory = join(corpus, 'cncf-production');
const sources = JSON.parse(readFileSync(join(corpus, 'SOURCES.json'), 'utf8')).sources;
const provenance = new Map(sources.map((s) => [s.corpus, s]));
const temp = mkdtempSync(join(tmpdir(), 'shear-rbac-study-'));
const manifestFile = join(temp, 'source.yaml');
const specFile = join(temp, 'scope.json');
const synthetic = 'shear-applicability-check';
const RBAC_KINDS = new Set(['Role', 'RoleBinding', 'ClusterRole', 'ClusterRoleBinding']);

const legacyReq = (namespace, sa, name, verb) => ({
  serviceAccount: { namespace: sa.namespace, name: sa.name },
  namespace,
  apiGroup: '',
  resource: 'configmaps',
  verb,
  name,
});
const k8sReq = (namespace, sa, apiGroup, resource, name, verb) => ({
  serviceAccount: { namespace: sa.namespace, name: sa.name },
  namespace,
  apiGroup,
  resource,
  verb,
  name,
});
const probe = legacyReq(synthetic, { namespace: synthetic, name: synthetic }, synthetic, 'update');
const legacyBase = { version: 1, scope: 'supplied-namespaced-rbac' };
const k8sBase = { version: 1, scope: 'supplied-kubernetes-rbac' };
const identity = (r) => JSON.stringify([r.kind, r.metadata?.namespace, r.metadata?.name]);

function acceptedLegacy(source) {
  writeFileSync(manifestFile, source);
  writeFileSync(specFile, JSON.stringify({ ...legacyBase, forbidden: [probe], required: [], edits: [] }));
  try {
    // A zero search budget still runs the adapter's actual source and model validation.
    runRbacRepair(manifestFile, specFile, { timeBudgetMs: 0 });
    return true;
  } catch {
    return false;
  }
}

function tryAcceptKubernetes(source, defaultNamespace) {
  const contract = JSON.stringify({
    ...k8sBase,
    ...(defaultNamespace ? { defaultNamespace } : {}),
    forbidden: [probe],
    required: [],
    edits: [],
  });
  try {
    runRbacRepairFromStrings(source, contract, { timeBudgetMs: 0 });
    return { accepted: true, reason: null };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    let category = 'other';
    if (msg.includes('specify defaultNamespace')) category = 'missing-namespace';
    else if (msg.includes('aggregationRule')) category = 'aggregation-rule';
    else if (msg.startsWith('Missing Role ') || msg.startsWith('Missing ClusterRole ')) {
      category = 'unresolved-external-role-ref';
    }
    return { accepted: false, reason: category, detail: msg.split('\n')[0] };
  }
}

function select(source, docs) {
  // No Kubernetes fields are defaulted, rewritten, or invented. Join the original document slices.
  return docs
    .map((d) => source.slice(d.range[0], d.range[2]).replace(/^(?:---[^\S\n]*\r?\n)/, ''))
    .join('\n---\n');
}

function allows(policy, name, verb) {
  const matches = (list, value) => list.includes('*') || list.includes(value);
  return (
    matches(policy.apiGroups, '') &&
    matches(policy.resources, 'configmaps') &&
    matches(policy.verbs, verb) &&
    (!policy.resourceNames?.length || policy.resourceNames.includes(name))
  );
}

function verifyNonRbacByteIdentical(originalSource, patchedSource) {
  const origDocs = parseAllDocuments(originalSource, { uniqueKeys: true });
  const newDocs = parseAllDocuments(patchedSource, { uniqueKeys: true });
  assert.equal(newDocs.length, origDocs.length, 'Document count changed after repair');
  const origStarts = origDocs.map((_, i) => (i === 0 ? 0 : origDocs[i - 1].range[2]));
  const newStarts = newDocs.map((_, i) => (i === 0 ? 0 : newDocs[i - 1].range[2]));
  let nonRbacChecked = 0;
  for (let i = 0; i < origDocs.length; i++) {
    const val = origDocs[i].toJS();
    if (!val || !RBAC_KINDS.has(val.kind)) {
      const before = originalSource.slice(origStarts[i], origStarts[i + 1]);
      const after = patchedSource.slice(newStarts[i], newStarts[i + 1]);
      assert.equal(after, before, `Non-RBAC document ${i} (${val?.kind ?? 'empty'}) changed bytes`);
      nonRbacChecked++;
    }
  }
  return nonRbacChecked;
}

function study(file) {
  const record = provenance.get('cncf-production/' + file);
  assert.ok(record, 'no provenance record for ' + file);
  const source = readFileSync(join(directory, file), 'utf8');
  const legacyRawAccepted = acceptedLegacy(source);
  const k8sStrict = tryAcceptKubernetes(source, undefined);
  const k8sDefNs = k8sStrict.accepted ? k8sStrict : tryAcceptKubernetes(source, 'default');

  const docs = parseAllDocuments(source);
  assert.ok(docs.every((d) => !d.errors.length), 'invalid corpus YAML: ' + file);
  const parsed = docs.map((d) => ({ doc: d, value: d.toJS() })).filter((r) => r.value);
  const rbac = parsed.filter((r) => ['Role', 'RoleBinding'].includes(r.value.kind));
  const clusterRbac = parsed.filter((r) => ['ClusterRole', 'ClusterRoleBinding'].includes(r.value.kind));
  const namespacedAccepted = rbac.length > 0 && acceptedLegacy(select(source, rbac.map((r) => r.doc)));
  const roles = rbac.filter((r) => r.value.kind === 'Role');
  const bindings = rbac.filter((r) => r.value.kind === 'RoleBinding');
  const clusterRoles = clusterRbac.filter((r) => r.value.kind === 'ClusterRole');
  const clusterRoleBindings = clusterRbac.filter((r) => r.value.kind === 'ClusterRoleBinding');

  // Legacy namespaced projection (preserved verbatim for before/after comparison).
  const retained = new Set();
  for (const b of bindings) {
    if (!b.value.metadata?.namespace || b.value.roleRef?.kind !== 'Role') continue;
    const matches = roles.filter(
      (r) =>
        r.value.metadata?.namespace === b.value.metadata.namespace &&
        r.value.metadata?.name === b.value.roleRef.name
    );
    if (matches.length !== 1 || !acceptedLegacy(select(source, [matches[0].doc, b.doc]))) continue;
    retained.add(matches[0]);
    retained.add(b);
  }
  const kept = rbac.filter((r) => retained.has(r));
  const projected = select(source, kept.map((r) => r.doc));
  const projectionAccepted = kept.length > 0 && acceptedLegacy(projected);
  const legacyTasks = [];
  let testedBaselineNames = 0;
  if (projectionAccepted) {
    const bySubject = new Map();
    for (const r of kept.filter((r) => r.value.kind === 'RoleBinding')) {
      const b = r.value;
      const role = kept.find((x) => identity(x.value) === JSON.stringify(['Role', b.metadata.namespace, b.roleRef.name])).value;
      for (const sa of b.subjects ?? []) {
        const k = JSON.stringify([b.metadata.namespace, sa.namespace, sa.name]);
        if (!bySubject.has(k)) bySubject.set(k, { sa, ns: b.metadata.namespace, rules: [] });
        bySubject.get(k).rules.push(...role.rules);
      }
    }
    for (const { sa, ns, rules } of bySubject.values()) {
      const names = new Set([synthetic]);
      for (const r of rules) {
        if (
          !(r.apiGroups.includes('') || r.apiGroups.includes('*')) ||
          !(r.resources.includes('configmaps') || r.resources.includes('*'))
        ) {
          continue;
        }
        for (const n of r.resourceNames ?? []) {
          if (/^[a-z0-9](?:[-.a-z0-9]*[a-z0-9])?$/.test(n)) names.add(n);
        }
      }
      for (const name of names) {
        testedBaselineNames++;
        if (!['get', 'update'].every((v) => rules.some((r) => allows(r, name, v)))) continue;
        const spec = {
          ...legacyBase,
          forbidden: [legacyReq(ns, sa, name, 'update')],
          required: [legacyReq(ns, sa, name, 'get')],
        };
        writeFileSync(manifestFile, projected);
        writeFileSync(specFile, JSON.stringify(spec));
        const bundle = runRbacRepair(manifestFile, specFile);
        assert.ok(verifyRbacRepair(manifestFile, specFile, bundle).valid, file + ': legacy replay failed');
        if (bundle.plan.status === 'optimal') assert.ok(bundle.plan.cost > 0 && bundle.patchedSource);
        legacyTasks.push({
          bindingNamespace: ns,
          serviceAccount: sa.namespace + '/' + sa.name,
          objectName: name,
          objectNameSource: name === synthetic ? 'synthetic' : 'manifest rule',
          status: bundle.plan.status,
          cost: bundle.plan.cost,
        });
      }
    }
  }

  // Full-bundle supplied-kubernetes-rbac repair tasks (no document stripping!).
  const fullBundleTasks = [];
  let fullBundleTestedTuples = 0;
  let fullBundleNonRbacDocsPreserved = 0;
  if (k8sDefNs.accepted) {
    const useDefaultNs = !k8sStrict.accepted;
    const contractBase = { ...k8sBase, ...(useDefaultNs ? { defaultNamespace: 'default' } : {}) };
    const allRoles = new Map();
    for (const r of roles) {
      allRoles.set(JSON.stringify(['Role', r.value.metadata.namespace ?? 'default', r.value.metadata.name]), r.value);
    }
    for (const cr of clusterRoles) {
      allRoles.set(JSON.stringify(['ClusterRole', '', cr.value.metadata.name]), cr.value);
    }

    const targets = [
      ['', 'configmaps'],
      ['', 'secrets'],
      ['coordination.k8s.io', 'leases'],
    ];

    const seenCandidate = new Set();
    for (const bWrap of [...bindings, ...clusterRoleBindings]) {
      const b = bWrap.value;
      const bNs = b.kind === 'RoleBinding' ? (b.metadata.namespace ?? 'default') : synthetic;
      const roleKey = JSON.stringify([
        b.roleRef.kind,
        b.roleRef.kind === 'ClusterRole' ? '' : bNs,
        b.roleRef.name,
      ]);
      const role = allRoles.get(roleKey);
      if (!role) continue;
      for (const s of b.subjects ?? []) {
        if (s.kind !== 'ServiceAccount') continue;
        const sa = { namespace: s.namespace ?? bNs, name: s.name };
        for (const [apiGroup, resource] of targets) {
          const names = new Set([synthetic]);
          for (const rule of role.rules ?? []) {
            if (!rule.apiGroups || !rule.resources) continue;
            if (
              !(rule.apiGroups.includes(apiGroup) || rule.apiGroups.includes('*')) ||
              !(rule.resources.includes(resource) || rule.resources.includes('*'))
            ) {
              continue;
            }
            for (const n of rule.resourceNames ?? []) {
              if (/^[a-z0-9](?:[-.a-z0-9]*[a-z0-9])?$/.test(n)) names.add(n);
            }
          }
          for (const objName of names) {
            const tupleKey = JSON.stringify([bNs, sa.namespace, sa.name, apiGroup, resource, objName]);
            if (seenCandidate.has(tupleKey)) continue;
            seenCandidate.add(tupleKey);
            fullBundleTestedTuples++;
            const reqGet = k8sReq(bNs, sa, apiGroup, resource, objName, 'get');
            const reqUpd = k8sReq(bNs, sa, apiGroup, resource, objName, 'update');
            const getCheck = runRbacRepairFromStrings(
              source,
              JSON.stringify({ ...contractBase, forbidden: [reqGet], required: [], edits: [] })
            );
            const updCheck = runRbacRepairFromStrings(
              source,
              JSON.stringify({ ...contractBase, forbidden: [reqUpd], required: [], edits: [] })
            );
            if (getCheck.plan.status !== 'infeasible' || updCheck.plan.status !== 'infeasible') continue;

            const specJson = JSON.stringify({ ...contractBase, forbidden: [reqUpd], required: [reqGet] });
            const bundle = runRbacRepairFromStrings(source, specJson);
            assert.ok(verifyRbacRepairFromStrings(source, specJson, bundle).valid, `${file}: full-bundle replay failed`);
            if (bundle.plan.status === 'optimal') {
              assert.ok(bundle.plan.cost > 0 && bundle.patchedSource);
              fullBundleNonRbacDocsPreserved += verifyNonRbacByteIdentical(source, bundle.patchedSource);
            }

            // Also test preserveOtherSupportedAccess: true on explicit manifest resourceNames.
            let relationalStatus = null;
            let relationalCost = null;
            if (objName !== synthetic) {
              const relSpecJson = JSON.stringify({
                ...contractBase,
                forbidden: [reqUpd],
                required: [reqGet],
                preserveOtherSupportedAccess: true,
              });
              const relBundle = runRbacRepairFromStrings(source, relSpecJson);
              assert.ok(
                verifyRbacRepairFromStrings(source, relSpecJson, relBundle).valid,
                `${file}: relational full-bundle replay failed`
              );
              relationalStatus = relBundle.plan.status;
              relationalCost = relBundle.plan.cost;
              if (relBundle.plan.status === 'optimal') {
                verifyNonRbacByteIdentical(source, relBundle.patchedSource);
              }
            }

            fullBundleTasks.push({
              bindingScope: b.kind === 'ClusterRoleBinding' ? 'cluster' : 'namespaced',
              bindingNamespace: bNs,
              serviceAccount: sa.namespace + '/' + sa.name,
              apiGroup,
              resource,
              objectName: objName,
              objectNameSource: objName === synthetic ? 'synthetic' : 'manifest rule',
              usedDefaultNamespace: useDefaultNs,
              status: bundle.plan.status,
              cost: bundle.plan.cost,
              ...(relationalStatus !== null ? { relationalStatus, relationalCost } : {}),
            });
          }
        }
      }
    }
  }

  return {
    file,
    upstream: record.repo,
    upstreamSource: record.sourceUrl ?? record.url + '/tree/' + record.commitSha,
    commitSha: record.commitSha ?? null,
    fixtureSha256: createHash('sha256').update(source).digest('hex'),
    bytes: Buffer.byteLength(source),
    declaresCrdFiltering: /CRDs? omitted|non-CRD resources/i.test(source.split('\n')[0]),
    documents: parsed.length,
    roles: roles.length,
    roleBindings: bindings.length,
    clusterRoles: clusterRoles.length,
    clusterRoleBindings: clusterRoleBindings.length,
    // Full Kubernetes RBAC scope (supplied-kubernetes-rbac)
    rawAccepted: k8sStrict.accepted,
    rawAcceptedWithDefaultNamespace: k8sDefNs.accepted,
    rejectionCategory: k8sDefNs.accepted ? null : k8sDefNs.reason,
    rejectionDetail: k8sDefNs.accepted ? null : k8sDefNs.detail,
    fullBundleTestedTuples,
    fullBundleNonRbacDocsPreserved,
    fullBundleTasks,
    // Legacy strict namespaced scope (supplied-namespaced-rbac) baseline
    legacyRawAccepted,
    namespacedAccepted,
    projectionAccepted,
    projectedRoles: kept.filter((r) => r.value.kind === 'Role').length,
    projectedRoleBindings: kept.filter((r) => r.value.kind === 'RoleBinding').length,
    testedBaselineNames,
    tasks: legacyTasks,
  };
}

try {
  const files = readdirSync(directory)
    .filter((f) => f.endsWith('.yaml'))
    .sort()
    .map(study);
  const count = (predicate) => files.filter(predicate).length;
  const sums = (k) => files.reduce((n, f) => n + f[k], 0);
  const legacyTasks = files.flatMap((f) => f.tasks);
  const fullTasks = files.flatMap((f) => f.fullBundleTasks);
  const relationalTasks = fullTasks.filter((t) => t.relationalStatus !== undefined);

  const rejectionBreakdown = {};
  for (const f of files) {
    if (f.rejectionCategory) {
      rejectionBreakdown[f.rejectionCategory] = (rejectionBreakdown[f.rejectionCategory] ?? 0) + 1;
    }
  }

  console.log(
    JSON.stringify(
      {
        study:
          'Offline applicability to existing checked-in distribution manifests comparing legacy supplied-namespaced-rbac vs full mixed-manifest supplied-kubernetes-rbac; all access requirements are synthetic. No cluster was queried. Sources were not independently downloaded or compared with current upstream bytes.',
        definitions: {
          rawAccepted:
            'Entire unmodified checked-in file accepted directly by supplied-kubernetes-rbac with zero defaultNamespace and zero document stripping.',
          rawAcceptedWithDefaultNamespace:
            'Entire unmodified checked-in file accepted directly by supplied-kubernetes-rbac when defaultNamespace is supplied for kubectl -n manifests.',
          legacyRawAccepted: 'Entire checked-in file accepted by the legacy supplied-namespaced-rbac scope.',
          projectionAccepted:
            'Legacy baseline: at least one RoleBinding referencing a same-file Role accepted in isolation (dropping non-RBAC and cluster-scoped objects).',
          fullBundleTasks:
            'On full unmodified bundles accepted by supplied-kubernetes-rbac, require get and forbid update on ConfigMaps, Secrets, and Leases (explicit rule resourceNames plus synthetic name) for each bound ServiceAccount, verifying proof replay and byte-for-byte non-RBAC preservation.',
        },
        summary: {
          files: files.length,
          totalNonemptyDocuments: sums('documents'),
          filesContainingAnyRbac: count((f) => f.roles + f.roleBindings + f.clusterRoles + f.clusterRoleBindings > 0),
          filesContainingNamespacedRbac: count((f) => f.roles + f.roleBindings > 0),
          roles: sums('roles'),
          roleBindings: sums('roleBindings'),
          clusterRoles: sums('clusterRoles'),
          clusterRoleBindings: sums('clusterRoleBindings'),
          // Full Kubernetes RBAC (supplied-kubernetes-rbac)
          rawAcceptedFiles: count((f) => f.rawAccepted),
          rawAcceptedWithDefaultNamespaceFiles: count((f) => f.rawAcceptedWithDefaultNamespace),
          rbacFilesAcceptedWithDefaultNamespace: count(
            (f) => f.rawAcceptedWithDefaultNamespace && f.roles + f.roleBindings + f.clusterRoles + f.clusterRoleBindings > 0
          ),
          failClosedRejections: rejectionBreakdown,
          fullBundleTestedTuples: sums('fullBundleTestedTuples'),
          fullBundleTasks: fullTasks.length,
          filesWithFullBundleTasks: count((f) => f.fullBundleTasks.length > 0),
          fullBundleOptimal: fullTasks.filter((t) => t.status === 'optimal').length,
          fullBundleInfeasible: fullTasks.filter((t) => t.status === 'infeasible').length,
          fullBundleBudget: fullTasks.filter((t) => t.status === 'budget').length,
          fullBundleRelationalExplicitTasks: relationalTasks.length,
          fullBundleRelationalOptimal: relationalTasks.filter((t) => t.relationalStatus === 'optimal').length,
          fullBundleNonRbacDocsVerifiedByteIdentical: sums('fullBundleNonRbacDocsPreserved'),
          // Legacy baseline (supplied-namespaced-rbac)
          legacyRawAcceptedFiles: count((f) => f.legacyRawAccepted),
          allNamespacedAcceptedFiles: count((f) => f.namespacedAccepted),
          projectedFiles: count((f) => f.projectionAccepted),
          projectedRoles: sums('projectedRoles'),
          projectedRoleBindings: sums('projectedRoleBindings'),
          recordedUpstreamCommitFiles: count((f) => f.commitSha),
          crdFilterMarkedFiles: count((f) => f.declaresCrdFiltering),
          baselineRequestTuples: sums('testedBaselineNames'),
          initiallyPermittedReadAndWrite: legacyTasks.length,
          filesWithInitiallyPermittedReadAndWrite: count((f) => f.tasks.length > 0),
          optimal: legacyTasks.filter((t) => t.status === 'optimal').length,
          infeasible: legacyTasks.filter((t) => t.status === 'infeasible').length,
          budget: legacyTasks.filter((t) => t.status === 'budget').length,
        },
        files,
      },
      null,
      2
    )
  );
} finally {
  rmSync(temp, { recursive: true, force: true });
}
