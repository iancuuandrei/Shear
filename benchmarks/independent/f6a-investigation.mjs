#!/usr/bin/env node
// F6a root-cause investigation (call-graph CVE reachability, 40 authored cases).
//
// The archived/reconstructed run left 16 expected-negative cases as UNCERTAIN_DYNAMIC. This script replays the
// reconstructed harness (benchmarks/independent/f7b-f7c-math-audit.mjs, S19/F6a block) and then varies ONLY the
// evidence contract: whether the benchmark supplies the explicit source-inventory attestation that the engine
// requires before it will assert absence (callGraph.ts: sourceInventoryComplete / buildManifest).
// It also audits the harness mapping: the reconstructed "strict" mapping sends UNREACHABLE_DEAD_CODE to
// 'unverified' (only CALL_GRAPH_PROVEN-but-unexposed was mapped to 'negative'), which would hide correct
// absence proofs. Diagnostic variants are never substituted for the official score.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const core = await import(pathToFileURL(path.join(ROOT, 'packages/core/dist/index.js')).href);
const { NativeRelateDriver } = await import(pathToFileURL(path.join(ROOT, 'packages/cli/dist/driver.js')).href);
const OUT = path.join(process.env.SHEAR_AUDIT_OUT ?? path.join(ROOT, 'benchmarks', 'results', 'complete-audit'), 'f6a');

const CONTRACTS = {
  original: undefined,
  attestedInventory: { sourceInventoryComplete: true },
  explicitlyIncompleteInventory: { sourceInventoryComplete: false },
};

// Corrected strict mapping: decided only when the engine states a decision.
const strictMap = (state, exposedProven) => {
  if (exposedProven) return 'positive';
  if (state === 'CALL_GRAPH_PROVEN') return 'negative'; // proven call but no exposed Tier-Zero route (cluster-isolated)
  if (state === 'UNREACHABLE_DEAD_CODE') return 'negative';
  return 'unverified'; // UNCERTAIN_DYNAMIC, PACKAGE_IMPORTED, NO_SOURCE_SCANNED
};
// Mapping used by the reconstructed harness (kept for comparison).
const reconstructedMap = (state, exposedProven) => exposedProven ? 'positive' : state === 'CALL_GRAPH_PROVEN' ? 'negative' : 'unverified';

const rows = [];
for (const sc of core.generateF6CallGraphScenarios()) {
  const row = { id: sc.id, language: sc.id.split('-')[1], expectedReachable: sc.expectedReachable, cveId: sc.cveId };
  for (const [name, options] of Object.entries(CONTRACTS)) {
    const db = new NativeRelateDriver(':memory:');
    try {
      const g = core.compileClusterGraph(sc.id, sc.inputs, options ? { callGraphOptions: options } : undefined);
      const bundle = core.parseSupplyChainInputs(sc.inputs);
      if (bundle.sboms?.length || bundle.scans?.length) {
        core.enrichAndClassifyVulnerabilities(bundle);
        core.attachSupplyChainAndCves(g, bundle);
      }
      const codeInputs = sc.inputs.filter((i) => /\.(js|ts|tsx|py|go|java)$/i.test(i.filename));
      if (!g.callGraph && codeInputs.length > 0) {
        g.callGraph = core.evaluateCodeReachability(g, new Map([[sc.workloadId, codeInputs]]), bundle, options).callGraph;
      }
      await core.ingestGraphToRelate(db, g, { includeFulltext: false, includeSbom: Boolean(g.sbomGraph), includeCallGraph: Boolean(g.callGraph) });
      const rep = await core.querySevenLayerReachability(db, { internetExposedOnly: true });
      const exposedProven = (rep.entries ?? []).some((e) => e.cveId === sc.cveId && e.codeReachable === 'CALL_GRAPH_PROVEN');
      const info = g.callGraph?.reachabilityByWorkloadCve?.[`${sc.workloadId}|${sc.cveId}`]
        ?? g.callGraph?.reachabilityByWorkloadCve?.[`${sc.workloadId}::${sc.cveId}`];
      const state = info?.state ?? 'NO_SOURCE_SCANNED';
      row[`${name}State`] = state;
      row[`${name}ExposedProven`] = exposedProven;
      row[`${name}Strict`] = strictMap(state, exposedProven);
      row[`${name}ReconstructedMapping`] = reconstructedMap(state, exposedProven);
      if (name === 'original') row.originalBarrier = info?.dynamicBarrierReason ?? '';
    } finally {
      await db.close();
    }
  }
  rows.push(row);
}

function tally(key) {
  const c = { tp: 0, tn: 0, fp: 0, fn: 0, unverifiedPos: 0, unverifiedNeg: 0 };
  for (const r of rows) {
    const o = r[key];
    if (r.expectedReachable) { if (o === 'positive') c.tp++; else if (o === 'negative') c.fn++; else c.unverifiedPos++; }
    else { if (o === 'negative') c.tn++; else if (o === 'positive') c.fp++; else c.unverifiedNeg++; }
  }
  const decided = c.tp + c.tn + c.fp + c.fn;
  return { ...c, total: rows.length, decided, coverage: decided / rows.length,
    conditionalAccuracy: decided ? (c.tp + c.tn) / decided : null, allCaseAccuracy: (c.tp + c.tn) / rows.length };
}
const summary = {};
for (const name of Object.keys(CONTRACTS)) {
  summary[name] = { strict: tally(`${name}Strict`), reconstructedMapping: tally(`${name}ReconstructedMapping`) };
}
const transitions = {};
for (const r of rows) {
  const k = `${r.expectedReachable ? 'pos' : 'neg'}: ${r.originalState} -> ${r.attestedInventoryState}`;
  transitions[k] = (transitions[k] ?? 0) + 1;
}
const barriers = {};
for (const r of rows.filter((x) => x.originalState === 'UNCERTAIN_DYNAMIC')) {
  const k = r.originalBarrier.replace(/for wl:[^;]+;/, 'for <workload>;').replace(/\d+ ad-hoc/, '<n> ad-hoc');
  barriers[k] = (barriers[k] ?? 0) + 1;
}
const report = { generatedAt: new Date().toISOString(), summary, transitions, uncertainBarrierReasons: barriers, rows };
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'f6a-investigation.json'), JSON.stringify(report, null, 2) + '\n');
const cols = Object.keys(rows[0]);
const esc = (v) => { const s = String(v ?? ''); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
fs.writeFileSync(path.join(OUT, 'f6a-cases.csv'), [cols.join(','), ...rows.map((r) => cols.map((c) => esc(r[c])).join(','))].join('\n') + '\n');
console.log(JSON.stringify({ summary, transitions, uncertainBarrierReasons: barriers }, null, 2));
