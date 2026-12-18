#!/usr/bin/env node
// Cyclonus root-cause investigation.
//
// 1. Re-derives all 243 expected cells from the upstream policy YAML with an INDEPENDENT NetworkPolicy
//    oracle (netpol-oracle.mjs) and compares them with the upstream analyze-probe.txt truth table.
// 2. Replays the exact conformance-test evaluation contract (packages/core/src/externalConformance.test.ts)
//    against the built @shear/core and records the full verdict (status, reason, coverage, unsupported
//    features) for every cell, not only the Boolean.
// 3. Runs diagnostic contract variants that change ONLY the harness evidence (telemetry coverage, flow
//    direction) to locate the source of UNVERIFIED. These variants are diagnostics: the official score
//    remains the original contract.
// Output: benchmarks/results/complete-audit/cyclonus/*.json|csv. Original evidence is never modified.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import YAML from 'yaml';
import { evaluateNetworkPolicies, clusterFromCyclonusProbe } from './netpol-oracle.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const CYC = path.join(ROOT, 'benchmarks', 'corpora', 'external-conformance', 'cyclonus');
const OUT = path.join(process.env.SHEAR_AUDIT_OUT ?? path.join(ROOT, 'benchmarks', 'results', 'complete-audit'), 'cyclonus');
const core = await import(pathToFileURL(path.join(ROOT, 'packages', 'core', 'dist', 'index.js')).href);

const probe = JSON.parse(fs.readFileSync(path.join(CYC, 'examples', 'probe.json'), 'utf8'));
const probeTxt = fs.readFileSync(path.join(CYC, 'examples', 'cyclonus-output', 'analyze-probe.txt'), 'utf8');
const polDir = path.join(CYC, 'networkpolicies', 'simple-example');
const polFiles = fs.readdirSync(polDir).filter((f) => f.endsWith('.yaml')).sort();
const read = (f) => fs.readFileSync(path.join(polDir, f), 'utf8');
const sets = {
  Ingress: polFiles.filter((f) => !f.includes('egress')),
  Egress: polFiles.filter((f) => f.includes('egress')),
  Combined: polFiles,
};

function parseMatrix(section) {
  const idx = probeTxt.indexOf(`${section}:`);
  const lines = probeTxt.slice(idx).split(/\r?\n/).slice(1, 14);
  const header = lines[1].split('|').map((s) => s.trim()).filter(Boolean);
  const grid = {};
  for (const line of lines.slice(3, 12)) {
    const cols = line.split('|').map((s) => s.trim()).filter(Boolean);
    grid[cols[0].toLowerCase()] = Object.fromEntries(header.map((h, j) => [h.toLowerCase(), cols[j + 1]]));
  }
  return grid;
}

const cluster = clusterFromCyclonusProbe(probe);
const podId = (ns, name) => `wl:${ns}/pod/${name}`;
const nodes = [
  ...Object.entries(probe.Resources.Namespaces).map(([ns, labels]) => ({
    id: `ns:${ns}`, label: 'Workload', kind: 'Namespace', name: ns, namespace: ns, tierZero: false,
    isEntryPoint: false, internetExposed: false, riskScore: 0, summary: ns, sourceFile: 'probe.json', sourceLine: 1,
    metadata: { labels: Object.entries(labels).map(([k, v]) => `${k}=${v}`).join(',') },
  })),
  ...probe.Resources.Pods.map((p) => ({
    id: podId(p.Namespace, p.Name), label: 'Workload', kind: 'Pod', name: p.Name, namespace: p.Namespace,
    tierZero: false, isEntryPoint: false, internetExposed: false, riskScore: 10, summary: `${p.Namespace}/${p.Name}`,
    sourceFile: 'probe.json', sourceLine: 1,
    metadata: { ip: p.IP, podIp: p.IP, labels: Object.entries(p.Labels).map(([k, v]) => `${k}=${v}`).join(',') },
  })),
];
const prof = (id, inbound) => ({
  workloadId: id, externalIngressRps: 0, internalInboundRps: inbound, kubeApiRps: 0, saTokenReadObserved: false,
  executedBinaries: [], accessedSensitiveFiles: [], runtimeLoadedLibraryHints: [], activeAlertCount: 0,
  maxAlertPriority: 'NONE', falcoRulesTriggered: [], policyDroppedInboundCount: 0,
});

// Contract variants. 'original' reproduces externalConformance.test.ts exactly.
const VARIANTS = {
  original: { allPodsProfiled: false, directionFromSection: false },
  allPodsProfiled: { allPodsProfiled: true, directionFromSection: false },
  egressDirection: { allPodsProfiled: false, directionFromSection: true },
  allPodsProfiledEgressDirection: { allPodsProfiled: true, directionFromSection: true },
  // CONFOUNDED diagnostic (kept for the record): both endpoints carry synthetic inbound+kube-API evidence.
  // The synthetic channels are themselves subject to the policy, so DISRUPTIVE can refer to them, not the cell.
  endpointBidirectionalCoverage: { allPodsProfiled: false, directionFromSection: false, endpointCoverage: true },
  // Policy-consistent auxiliary coverage: for each flow endpoint and each governed direction not already covered
  // by the cell flow, add ONE observed auxiliary flow to/from a peer that the independent oracle allows. Any
  // DISRUPTIVE verdict can then only be caused by the cell flow (or by a Shear disagreement on an aux flow,
  // which is recorded separately). Oracle-assisted => diagnostic only, never a score.
  oracleConsistentAuxiliaryCoverage: { auxCoverage: true },
  // Robustness: same construction but the LAST allowed peer is chosen (peer-choice sensitivity).
  oracleConsistentAuxiliaryCoverageLastPeer: { auxCoverage: true, lastPeer: true },
};

function auxiliaryFlows(section, policies, srcP, dstP, lastPeer = false) {
  const pods = cluster.pods;
  const find = (P) => pods.find((p) => p.namespace === P.Namespace && p.name === P.Name);
  const s = find(srcP), d = find(dstP);
  const dirs = section === 'Ingress' ? ['inbound'] : section === 'Egress' ? ['outbound'] : ['inbound', 'outbound'];
  const aux = [];
  const unanswerable = [];
  const key = (p) => `${p.namespace}/${p.name}`;
  for (const t of s === d ? [s] : [s, d]) {
    for (const dir of dirs) {
      const coveredByCell = (dir === 'inbound' && t === d) || (dir === 'outbound' && t === s);
      if (coveredByCell) continue;
      const peers = [...pods.filter((p) => p !== t), t];
      if (lastPeer) peers.reverse();
      const peer = peers.find((p) => dir === 'inbound'
        ? evaluateNetworkPolicies(policies, cluster, p, t).allowed
        : evaluateNetworkPolicies(policies, cluster, t, p).allowed);
      if (!peer) { unanswerable.push(`${key(t)}:${dir}`); continue; }
      aux.push(dir === 'inbound' ? [peer, t] : [t, peer]);
    }
  }
  return { aux, unanswerable };
}

function shearVerdict(section, policyYaml, srcP, dstP, variant, policies) {
  const sId = podId(srcP.Namespace, srcP.Name);
  const dId = podId(dstP.Namespace, dstP.Name);
  const graph = {
    name: 'cyclonus-conformance', nodes,
    edges: [{
      id: 'e-pol', from: sId, to: dId, kind: 'CVE_CLUSTER_NETWORK_RCE', layer: 'vulnerability', technique: 'conformance',
      mitreId: 'T1190', severity: 'HIGH', weight: 1, remediable: true, cutId: 'apply-cyclonus',
      remediationKind: 'apply-network-policy', remediationTitle: 'cyclonus', remediationSummary: 'cyclonus',
      remediationPatch: policyYaml, reason: 'cyclonus', sourceFile: 'cyclonus', sourceLine: 1, resourceRef: dId,
      evidenceState: 'PROVEN',
    }],
    stats: { resourcesParsed: nodes.length, namespaces: 3, workloads: 9, principals: 0, roles: 0, secrets: 0,
      cloudRoles: 0, tierZeroCount: 0, internetExposedCount: 0, parseMs: 0, compileMs: 0 },
    warnings: [],
  };
  let byWorkload = sId === dId ? { [sId]: prof(sId, 10) } : { [sId]: prof(sId, 0), [dId]: prof(dId, 10) };
  if (variant.endpointCoverage) {
    const both = (id) => ({ ...prof(id, 10), kubeApiRps: 1 });
    byWorkload = { [sId]: both(sId), [dId]: both(dId) };
  }
  if (variant.allPodsProfiled) {
    byWorkload = Object.fromEntries(probe.Resources.Pods.map((p) => {
      const id = podId(p.Namespace, p.Name);
      return [id, prof(id, id === dId ? 10 : 0)];
    }));
  }
  const flows = [{ srcWorkloadId: sId, dstWorkloadId: dId, dstPort: 80, protocol: 'TCP',
    direction: variant.directionFromSection && section === 'Egress' ? 'EGRESS' : 'INGRESS',
    forwardedCount: 600, droppedCount: 0, observedRps: 10, httpMethodsPaths: [] }];
  let unanswerable = [];
  if (variant.auxCoverage) {
    const a = auxiliaryFlows(section, policies, srcP, dstP, variant.lastPeer);
    unanswerable = a.unanswerable;
    for (const [from, to] of a.aux) {
      const f = podId(from.namespace, from.name), t = podId(to.namespace, to.name);
      flows.push({ srcWorkloadId: f, dstWorkloadId: t, dstPort: 80, protocol: 'TCP', direction: 'INGRESS',
        forwardedCount: 60, droppedCount: 0, observedRps: 1, httpMethodsPaths: [] });
      byWorkload[t] = { ...(byWorkload[t] ?? prof(t, 0)), internalInboundRps: (byWorkload[t]?.internalInboundRps ?? 0) + 1 };
      byWorkload[f] ??= prof(f, 0);
    }
  }
  const telemetry = {
    windowSeconds: 60, hubbleEventsParsed: 600, tetragonEventsParsed: 0, falcoAlertsParsed: 0, flows, byWorkload,
  };
  const v = core.verifyCounterfactualAvailability(graph, ['apply-cyclonus'], telemetry);
  return { ...v, unanswerable, auxFlows: flows.slice(1).map((f) => `${f.srcWorkloadId}->${f.dstWorkloadId}`) };
}

const outcomeOf = (status) => status === 'DISRUPTIVE' ? 'negative'
  : ['VERIFIED', 'OBSERVED_SAFE'].includes(status) ? 'positive' : 'unverified';

const rows = [];
const referenceDisagreements = [];
for (const section of ['Ingress', 'Egress', 'Combined']) {
  const grid = parseMatrix(section);
  const yamlText = sets[section].map(read).join('\n---\n');
  const policies = sets[section].flatMap((f) => YAML.parseAllDocuments(read(f)).map((d) => d.toJSON()).filter(Boolean));
  for (const srcP of probe.Resources.Pods) for (const dstP of probe.Resources.Pods) {
    const srcKey = `${srcP.Namespace}/${srcP.Name}`;
    const dstKey = `${dstP.Namespace}/${dstP.Name}`;
    const src = cluster.pods.find((p) => p.namespace === srcP.Namespace && p.name === srcP.Name);
    const dst = cluster.pods.find((p) => p.namespace === dstP.Namespace && p.name === dstP.Name);
    const oracle = evaluateNetworkPolicies(policies, cluster, src, dst, 80, 'TCP');
    const cell = grid[srcKey][dstKey];
    const label = cell === '.' ? 'positive' : 'negative';
    if ((oracle.allowed ? 'positive' : 'negative') !== label) referenceDisagreements.push({ section, srcKey, dstKey, cell, oracle });
    const row = {
      id: `${section}/${srcKey}/${dstKey}`, section, src: srcKey, dst: dstKey, selfTraffic: srcKey === dstKey,
      upstreamCell: cell, label, independentOracleAllowed: oracle.allowed,
      srcInPolicyNamespace: srcP.Namespace === 'y', dstInPolicyNamespace: dstP.Namespace === 'y',
      egressSelectedBy: oracle.egressSelectedBy.join(';'), ingressSelectedBy: oracle.ingressSelectedBy.join(';'),
    };
    for (const [vname, variant] of Object.entries(VARIANTS)) {
      const v = shearVerdict(section, yamlText, srcP, dstP, variant, policies);
      row[`${vname}Status`] = v.status;
      row[`${vname}Outcome`] = outcomeOf(v.status);
      if (vname === 'original') {
        row.originalReason = v.reason;
        row.originalTelemetryCoverage = v.telemetryCoverage;
        row.originalUnsupportedFeatures = (v.unsupportedPolicyFeatures ?? []).join(';');
        row.originalAffectedDependencies = (v.affectedDependencies ?? []).length;
        row.originalDisruptedRps = v.disruptedRps;
      }
      if (vname === 'oracleConsistentAuxiliaryCoverage') {
        row.auxFlows = v.auxFlows.join(';');
        row.auxCoverageUnanswerable = v.unanswerable.join(';');
        row.auxReason = v.reason;
        row.auxAffected = (v.affectedDependencies ?? []).map((d) => `${d.fromId}->${d.toId}`).join(';');
      }
    }
    rows.push(row);
  }
}

// Root-cause clustering of the UNVERIFIED cells by the verifier's own stated reason (normalised).
const normalise = (r) => String(r ?? '').replace(/wl:[a-z]\/pod\/[a-z]/g, '<pod>').replace(/\d+(\.\d+)?/g, '<n>');
const unverified = rows.filter((r) => r.originalStatus === 'UNVERIFIED');
const byReason = {};
for (const r of unverified) (byReason[normalise(r.originalReason)] ??= []).push(r.id);
const structural = {};
for (const r of unverified) {
  const k = `selfTraffic=${r.selfTraffic} srcInY=${r.srcInPolicyNamespace} dstInY=${r.dstInPolicyNamespace} coverage=${r.originalTelemetryCoverage}`;
  structural[k] = (structural[k] ?? 0) + 1;
}

function summarise(prefix) {
  const c = { total: rows.length, expectedAllow: 0, expectedDeny: 0, tp: 0, tn: 0, fp: 0, fn: 0, unverifiedAllow: 0, unverifiedDeny: 0 };
  for (const r of rows) {
    const o = r[`${prefix}Outcome`];
    if (r.label === 'positive') { c.expectedAllow++; if (o === 'positive') c.tp++; else if (o === 'negative') c.fn++; else c.unverifiedAllow++; }
    else { c.expectedDeny++; if (o === 'negative') c.tn++; else if (o === 'positive') c.fp++; else c.unverifiedDeny++; }
  }
  const decided = c.tp + c.tn + c.fp + c.fn;
  return { ...c, decided, coverage: decided / c.total, conditionalAccuracy: decided ? (c.tp + c.tn) / decided : null,
    allCaseAccuracy: (c.tp + c.tn) / c.total, abstentionRate: (c.total - decided) / c.total };
}

const report = {
  generatedAt: new Date().toISOString(),
  question: 'Does Shear\'s Cyclonus conformance test evaluate the same property as the Cyclonus truth table?',
  reference: {
    source: 'mattfenwick/cyclonus examples/cyclonus-output/analyze-probe.txt (pinned corpus)',
    independentOracle: 'benchmarks/independent/netpol-oracle.mjs (no @shear/core imports)',
    cellsCompared: rows.length,
    disagreements: referenceDisagreements.length,
    disagreementRows: referenceDisagreements,
  },
  contracts: Object.fromEntries(Object.keys(VARIANTS).map((v) => [v, summarise(v)])),
  unverifiedRootCause: { count: unverified.length, byVerifierReason: Object.fromEntries(Object.entries(byReason).map(([k, v]) => [k, { count: v.length, examples: v.slice(0, 4) }])), byStructure: structural },
};
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'cyclonus-investigation.json'), JSON.stringify({ ...report, rows }, null, 2) + '\n');
const cols = Object.keys(rows[0]);
const esc = (v) => { const s = String(v ?? ''); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
fs.writeFileSync(path.join(OUT, 'cyclonus-cells.csv'), [cols.join(','), ...rows.map((r) => cols.map((c) => esc(r[c])).join(','))].join('\n') + '\n');
console.log(JSON.stringify(report, null, 2));
