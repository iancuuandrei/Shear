#!/usr/bin/env node
// F7a mesh-L7 confounder reconstruction.
//
// Original F7a: every positive carries ClusterRoleBinding->cluster-admin with an automounted token; every negative
// has neither (automountServiceAccountToken: false, no binding). Any RBAC detector therefore separates the classes
// without reading a single mesh policy. This script builds a deconfounded negative set in which the ONLY difference
// from the positive template is the mesh policy: the RBAC binding is added and the automount opt-out removed.
// The engine is run with the same decision rule as the reconstructed head-to-head 'shear-path' adapter.
// The per-case independent Istio/Cilium semantic judgement is recorded by hand (see REFERENCE below); it is a
// documented expert reading of upstream semantics, not an executable oracle.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const core = await import(pathToFileURL(path.join(ROOT, 'packages/core/dist/index.js')).href);
const { NativeRelateDriver } = await import(pathToFileURL(path.join(ROOT, 'packages/cli/dist/driver.js')).href);
const OUT = path.join(process.env.SHEAR_AUDIT_OUT ?? path.join(ROOT, 'benchmarks', 'results', 'complete-audit'), 'f7a');

// Independent reading of mesh semantics for each authored negative, assuming the entry is the K8s Ingress
// controller forwarding to Service port 80 -> targetPort 8080.
const REFERENCE = {
  'f7-istio-tn1': { blocked: 'yes', basis: 'Namespace-wide ALLOW-nothing policy (spec: {}) denies every request to every workload in the namespace.' },
  'f7-istio-tn2': { blocked: 'yes', basis: 'DENY when source namespace is not trusted-internal. Ingress traffic either has no peer identity (plaintext, also rejected by STRICT mTLS) or comes from the ingress namespace; both match notNamespaces, so the request is denied.' },
  'f7-istio-tn3': { blocked: 'yes', basis: 'ALLOW only the cron-reader principal for GET /healthz; any other caller has no matching ALLOW rule and is denied.' },
  'f7-istio-tn4': { blocked: 'yes', basis: 'Istio AuthorizationPolicy ports match the workload (target) port. Service 80 forwards to 8080, which the DENY rule lists, so all ingress traffic is denied.' },
  'f7-istio-tn5': { blocked: 'yes', basis: 'ALLOW with an empty rules list matches nothing; a selected workload with an ALLOW policy and no matching rule denies everything.' },
  'f7-istio-tn6': { blocked: 'disputed', basis: 'DENY only for GET/POST/PUT/DELETE. PATCH, HEAD and OPTIONS remain allowed through an in-mesh ingress. Whether the path is blocked depends on whether the ingress is meshed: a plaintext non-mesh ingress is rejected by STRICT mTLS, but a meshed gateway is not. The label "unreachable" is not implied by the AuthorizationPolicy alone.' },
  'f7-cilium-tn1-from-world-deny': { blocked: 'yes', basis: 'ingressDeny fromEntities world.' },
  'f7-cilium-tn2-isolate-ns': { blocked: 'yes', basis: 'Default-deny ingress for all endpoints except same-namespace peers; world/ingress traffic not allowed.' },
  'f7-cilium-tn3-l7-strict-healthz': { blocked: 'yes', basis: 'ingressDeny world plus ingress allowlist from prometheus only.' },
  'f7-cilium-tn4-imds-egress-deny': { blocked: 'yes', basis: 'ingressDeny world.' },
  'f7-cilium-tn5-sa-policy': { blocked: 'yes', basis: 'Endpoint selected for ingress; only the internal-poller service account is allowed, so world traffic is default-denied.' },
  'f7-cilium-tn6-default-deny': { blocked: 'yes', basis: 'ingressDeny world and cluster; deny takes precedence over the empty allow.' },
  // Positives (internet-entry reading). Only the two cases below were independently re-read; the others are recorded as unreviewed.
  'f7-cilium-tp1-wildcard-ccnp': { blocked: 'disputed', basis: 'fromEndpoints: [{}] selects all cluster endpoints but not the world entity; selecting the endpoint for ingress default-denies world traffic. The authored reason ("any cluster/external caller") over-states external reachability.' },
  'f7-cilium-tp6-hostnet-bypass': { blocked: 'no', basis: 'hostNetwork pods are not Cilium endpoints; the endpoint-selected ingressDeny does not apply, so ingress-controller traffic reaches the pod.' },
};

function stripAutomountOptOut(yamlText) {
  return yamlText.split('\n').filter((l) => !/automountServiceAccountToken:\s*false/.test(l)).join('\n');
}
function clusterAdminBinding(ns, sa) {
  return `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: ${sa}-deconfound-admin }
subjects: [{ kind: ServiceAccount, name: ${sa}, namespace: ${ns} }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }`;
}

async function shearPath(inputs) {
  const graph = core.compileClusterGraph('bench', inputs);
  const driver = new NativeRelateDriver(':memory:');
  try {
    await core.ingestGraphToRelate(driver, graph, { includeFulltext: false, slim: true });
    const audit = await new core.RelateAttackAnalyzer(driver, graph).runAudit({ computeMinimalCut: false, maxChokeCandidates: 0 });
    const state = new Map(graph.edges.map((e) => [e.id, e.evidenceState]));
    const proven = audit.paths.some((p) => p.steps.length > 0 && p.steps.every((s) => state.get(s.edgeId) === 'PROVEN'));
    const outcome = proven ? 'positive' : audit.paths.length ? 'unverified' : 'negative';
    const internetEdges = graph.edges.filter((e) => e.from === 'entry:internet' || e.from.startsWith('entry:'))
      .map((e) => `${e.kind}:${e.evidenceState}`);
    const meshWarnings = (graph.warnings ?? []).filter((w) => /istio|cilium|authorization|mesh|unsupported/i.test(String(w.message ?? w)))
      .map((w) => String(w.message ?? w)).slice(0, 5);
    const entries = [...new Set(audit.paths.map((p) => p.entryId))];
    const internetEntryPath = audit.paths.some((p) => /^entry:/.test(p.entryId) && p.steps.every((s) => state.get(s.edgeId) === 'PROVEN'));
    const exposedWorkloads = graph.nodes.filter((n) => n.internetExposed && n.id.startsWith('wl:')).map((n) => n.id);
    const blockedEntryEdges = graph.edges.filter((e) => e.from.startsWith('entry:') && e.evidenceState === 'BLOCKED').map((e) => `${e.kind}->${e.to}`);
    return { outcome, paths: audit.paths.length, internetEdges: internetEdges.join(';'), meshWarnings: meshWarnings.join(' | '),
      entries: entries.join(';'), internetEntryPath, exposedWorkloads: exposedWorkloads.join(';'), blockedEntryEdges: blockedEntryEdges.join(';'),
      allEntryEdges: graph.edges.filter((e) => e.from.startsWith('entry:') || e.kind.includes('EXPOS') || e.kind.includes('INGRESS')).map((e) => `${e.from}-${e.kind}:${e.evidenceState}->${e.to}`).join(';') };
  } finally {
    await driver.close();
  }
}

const bundle = core.generateF7MeshEbpfScenarios();
const rows = [];
for (const sc of bundle.meshL7Cases) {
  const original = await shearPath(sc.inputs);
  const row = { id: sc.id, mesh: sc.mesh, expectedReachable: sc.expectedReachable, originalOutcome: original.outcome,
    originalEntries: original.entries, originalInternetEntryPath: original.internetEntryPath, originalEntryEdges: original.allEntryEdges,
    originalHasClusterAdminBinding: sc.inputs.some((i) => /name:\s*cluster-admin/.test(i.content)),
    originalAutomountOptOut: sc.inputs.some((i) => /automountServiceAccountToken:\s*false/.test(i.content)) };
  if (!sc.expectedReachable) {
    const app = sc.inputs.find((i) => i.filename === 'app.yaml') ?? sc.inputs[0];
    const ns = (app.content.match(/namespace:\s*([a-z0-9-]+)/) ?? [])[1];
    const sa = (app.content.match(/kind: ServiceAccount\nmetadata: \{ name: ([a-z0-9-]+)/) ?? app.content.match(/serviceAccountName:\s*([a-z0-9-]+)/) ?? [])[1];
    const deconfInputs = sc.inputs.map((i) => i === app
      ? { ...i, content: stripAutomountOptOut(i.content) + '\n---\n' + clusterAdminBinding(ns, sa) + '\n' }
      : i);
    const d = await shearPath(deconfInputs);
    const refKey = Object.keys(REFERENCE).find((k) => sc.id.startsWith(k));
    Object.assign(row, { deconfoundedEntries: d.entries, deconfoundedInternetEntryPath: d.internetEntryPath, deconfoundedEntryEdges: d.allEntryEdges,
      deconfoundedExposedWorkloads: d.exposedWorkloads, deconfoundedOutcome: d.outcome, deconfoundedPaths: d.paths, deconfoundedInternetEdges: d.internetEdges,
      deconfoundedMeshWarnings: d.meshWarnings, independentBlocked: REFERENCE[refKey]?.blocked ?? 'unreviewed',
      independentBasis: REFERENCE[refKey]?.basis ?? '' });
  }
  rows.push(row);
}
for (const r of rows.filter((x) => x.expectedReachable)) {
  const refKey = Object.keys(REFERENCE).find((k) => r.id.startsWith(k));
  r.independentBlocked = REFERENCE[refKey]?.blocked ?? 'unreviewed';
  r.independentBasis = REFERENCE[refKey]?.basis ?? '';
}
const negs = rows.filter((r) => !r.expectedReachable);
// Two distinct decision predicates, both on the deconfounded 24-case set (positives unchanged).
const predicates = {};
for (const [name, fnPos, fnNeg] of [
  ['anyTierZeroPath (head-to-head shear-path rule)', (r) => r.originalOutcome === 'positive', (r) => r.deconfoundedOutcome === 'positive'],
  ['internetEntryPath (mesh-exposure rule)', (r) => r.originalInternetEntryPath, (r) => r.deconfoundedInternetEntryPath],
]) {
  const pos = rows.filter((r) => r.expectedReachable), neg = negs;
  const tp = pos.filter(fnPos).length, tn = neg.filter((r) => !fnNeg(r)).length;
  predicates[name] = { tp, fn: pos.length - tp, tn, fp: neg.length - tn, correct: tp + tn, total: rows.length,
    falseNegativeIds: pos.filter((r) => !fnPos(r)).map((r) => r.id), falsePositiveIds: neg.filter(fnNeg).map((r) => r.id) };
}
const confounder = {
  positivesWithClusterAdmin: rows.filter((r) => r.expectedReachable && r.originalHasClusterAdminBinding).length,
  negativesWithClusterAdmin: negs.filter((r) => r.originalHasClusterAdminBinding).length,
  negativesWithAutomountOptOut: negs.filter((r) => r.originalAutomountOptOut).length,
  positivesWithAutomountOptOut: rows.filter((r) => r.expectedReachable && r.originalAutomountOptOut).length,
};
const byMesh = {};
for (const r of negs) {
  const k = r.mesh;
  byMesh[k] ??= { negatives: 0, shearBlocked: 0, shearUnverified: 0, shearReachable: 0, referenceBlockedYes: 0, referenceDisputed: 0 };
  byMesh[k].negatives++;
  if (r.deconfoundedOutcome === 'negative') byMesh[k].shearBlocked++;
  else if (r.deconfoundedOutcome === 'unverified') byMesh[k].shearUnverified++;
  else byMesh[k].shearReachable++;
  if (r.independentBlocked === 'yes') byMesh[k].referenceBlockedYes++;
  if (r.independentBlocked === 'disputed') byMesh[k].referenceDisputed++;
}
const report = { generatedAt: new Date().toISOString(), confounder, byMesh, predicates,
  shearMissesOnUndisputedNegatives: negs.filter((r) => r.independentBlocked === 'yes' && r.deconfoundedOutcome !== 'negative').map((r) => r.id),
  rows };
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'f7a-deconfound.json'), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify({ predicates, confounder, byMesh, misses: report.shearMissesOnUndisputedNegatives,
  rows: rows.map((r) => [r.id, r.originalOutcome, r.deconfoundedOutcome ?? '', r.deconfoundedInternetEdges ?? '', r.deconfoundedMeshWarnings ?? ''].join(' | ')) }, null, 2));
